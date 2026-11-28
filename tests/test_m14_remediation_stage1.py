"""Milestone 14 Stage 1 Unit Tests: Errors, Models, and Logical-Path Grouping."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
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
    PathHop,
    ProjectionGranularity,
    TraceableAttackPath,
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
    MitigationConflictError,
    MitigationError,
    PathMitigationOutcome,
    PathMitigationStatus,
    REVISION7_VIEW_PRECEDENCE,
    RemediationRecommendation,
    SIMULATION_DISCLAIMER,
    TargetMitigationOutcome,
    TargetReachabilityStatus,
    UnsupportedMitigationScoreError,
    group_path_scores_by_logical_path,
    is_positive_numeric_risk,
    select_dominant_path_score,
)
from attack_path_analyzer.risk_scoring import (
    AssessmentRiskSummary,
    RiskBand,
    RiskScore,
    RiskScoreStatus,
    RiskScoringPolicy,
    RiskView,
    score_attack_path,
    score_transition,
)


def _u() -> str:
    return str(uuid.uuid4())


def _make_path_score(
    *,
    assessment_id: str,
    path_id: str,
    view: RiskView,
    tech_min: float | None = None,
    tech_max: float | None = None,
    accepted_eligible: bool = False,
    subject_type: str = "path",
    contribution_views: tuple[RiskView, ...] | None = None,
    score_id: str | None = None,
) -> RiskScore:
    if tech_min is None or tech_max is None:
        status = RiskScoreStatus.INELIGIBLE if view == RiskView.REJECTED else RiskScoreStatus.UNAVAILABLE
        band = RiskBand.INELIGIBLE if view == RiskView.REJECTED else RiskBand.UNAVAILABLE
    elif tech_min == tech_max:
        status = RiskScoreStatus.COMPLETE
        band = RiskBand.HIGH if tech_min >= 50.0 else RiskBand.LOW
    else:
        status = RiskScoreStatus.BOUNDED
        band = RiskBand.BOUNDED
    return RiskScore(
        score_id=score_id or f"m13-score:{uuid.uuid4().hex}",
        assessment_id=assessment_id,
        subject_type=subject_type,
        subject_id=path_id,
        technical_score_min=tech_min,
        technical_score_max=tech_max,
        technical_score_status=status,
        technical_risk_band=band,
        score_view=view,
        accepted_eligible=accepted_eligible,
        contribution_views=(view,) if contribution_views is None else contribution_views,
        verification_status=(
            VerificationStatus.REJECTED if view == RiskView.REJECTED else VerificationStatus.UNVERIFIED
        ),
        calculation_version="m13-v2",
    )


class M14Stage1ErrorsAndModelsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        self.asm_id = _u()
        self.other_asm_id = _u()
        self.asset_a = _u()
        self.asset_b = _u()
        self.service_id = _u()
        self.finding_id = _u()
        self.trans_id = _u()
        self.path_id = _u()

    def test_exception_hierarchy_and_codes(self) -> None:
        for exc_cls in (
            InvalidMitigationTargetError,
            MitigationConflictError,
            CrossAssessmentMitigationError,
            DuplicateActionError,
            DuplicatePathGroupError,
            InvalidMitigationScenarioError,
            UnsupportedMitigationScoreError,
        ):
            err = exc_cls("boom", assessment_id=self.asm_id, diagnostic_ids=["b", "a", "b"])
            self.assertIsInstance(err, MitigationError)
            self.assertIsInstance(err, ValueError)
            self.assertEqual(err.diagnostic_ids, ("a", "b"))
            self.assertTrue(err.code.startswith("M14-E-"))

    def test_mitigation_action_deterministic_id_and_immutability(self) -> None:
        a1 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block SSH ingress",
            target_asset_ids=[self.asset_b, self.asset_a],
            rationale="Segment external entry",
        )
        a2 = MitigationAction(
            assessment_id=self.asm_id,
            action_type="firewall_block",
            label="Block SSH ingress",
            target_asset_ids=(self.asset_a, self.asset_b),
            rationale="Segment external entry",
        )
        self.assertTrue(a1.action_id.startswith("m14-action:"))
        self.assertEqual(a1.action_id, a2.action_id)
        self.assertEqual(a1.target_asset_ids, tuple(sorted((self.asset_a, self.asset_b))))
        with self.assertRaises(FrozenInstanceError):
            a1.label = "changed"  # type: ignore[misc]

    def test_mitigation_action_rejects_invalid_targets_and_secrets(self) -> None:
        with self.assertRaises(InvalidMitigationTargetError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.PATCH_FINDING,
                label="Patch CVE",
                target_service_ids=(self.service_id,),
            )
        with self.assertRaises(InvalidMitigationTargetError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.DISABLE_SERVICE,
                label="Stop service",
                target_asset_ids=(self.asset_a,),
                target_service_ids=(self.service_id,),
            )
        with self.assertRaises(InvalidMitigationTargetError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.ISOLATE_ASSET,
                label="Isolate host",
                target_asset_ids=(self.asset_a,),
                target_transition_ids=(self.trans_id,),
            )
        with self.assertRaises(InvalidMitigationTargetError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.FIREWALL_BLOCK,
                label="Block FW",
                target_asset_ids=(self.asset_a,),
                condition_overrides={"firewall_blocked": True},
            )
        with self.assertRaises(InvalidMitigationScenarioError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.CONDITION_OVERRIDE,
                label="Bad identifier",
                condition_overrides={"class": True},
            )
        with self.assertRaises(TypeError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.CONDITION_OVERRIDE,
                label="Non-bool override",
                condition_overrides={"firewall_blocked": 1},  # type: ignore[dict-item]
            )
        with self.assertRaises(InvalidMitigationScenarioError):
            MitigationAction(
                assessment_id=self.asm_id,
                action_type=MitigationActionType.PATCH_FINDING,
                label="PASSWORD=12345",
                target_finding_ids=(self.finding_id,),
            )

    def test_scenario_order_independence_deduplication_and_conflict_checks(self) -> None:
        patch = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch CVE-1",
            target_finding_ids=(self.finding_id,),
        )
        fw = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.FIREWALL_BLOCK,
            label="Block port",
            target_asset_ids=(self.asset_a,),
        )

        s1 = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Combined Plan",
            actions=(patch, fw, patch),
            created_at=self.now,
        )
        s2 = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Combined Plan",
            actions=(fw, patch),
            created_at=self.now,
        )
        self.assertTrue(s1.scenario_id.startswith("m14-scenario:"))
        self.assertEqual(s1.scenario_id, s2.scenario_id)
        self.assertEqual(s1.actions, s2.actions)
        self.assertEqual(len(s1.actions), 2)

        # Duplicate action_id with DIFFERENT payload must fail closed
        a_one = MitigationAction(
            action_id="m14-action:custom-1",
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch A",
            target_finding_ids=(self.finding_id,),
        )
        a_two_diff = MitigationAction(
            action_id="m14-action:custom-1",
            assessment_id=self.asm_id,
            action_type=MitigationActionType.PATCH_FINDING,
            label="Patch B",
            target_finding_ids=(self.finding_id,),
        )
        with self.assertRaises(DuplicateActionError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Conflict IDs",
                actions=(a_one, a_two_diff),
                created_at=self.now,
            )

        # Contradictory CONDITION_OVERRIDE actions on overlapping transition must fail closed
        ov1 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.CONDITION_OVERRIDE,
            label="Enable firewall",
            target_transition_ids=(self.trans_id,),
            condition_overrides={"firewall_blocked": True},
        )
        ov2 = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.CONDITION_OVERRIDE,
            label="Disable firewall",
            target_transition_ids=(self.trans_id,),
            condition_overrides={"firewall_blocked": False},
        )
        with self.assertRaises(MitigationConflictError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Contradiction",
                actions=(ov1, ov2),
                created_at=self.now,
            )

    def test_scenario_rejects_cross_assessment_empty_and_naive_datetime(self) -> None:
        other_action = MitigationAction(
            assessment_id=self.other_asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate",
            target_asset_ids=(self.asset_a,),
        )
        with self.assertRaises(CrossAssessmentMitigationError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Cross",
                actions=(other_action,),
                created_at=self.now,
            )
        with self.assertRaises(InvalidMitigationScenarioError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Empty",
                actions=(),
                created_at=self.now,
            )
        with self.assertRaises(InvalidMitigationScenarioError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Naive",
                actions=(
                    MitigationAction(
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Isolate",
                        target_asset_ids=(self.asset_a,),
                    ),
                ),
                created_at=datetime(2026, 11, 28, 12, 0, 0),
            )
        with self.assertRaises(InvalidMitigationScenarioError):
            DomainMitigationScenario(
                assessment_id=self.asm_id,
                name="Non-UTC offset",
                actions=(
                    MitigationAction(
                        assessment_id=self.asm_id,
                        action_type=MitigationActionType.ISOLATE_ASSET,
                        label="Isolate",
                        target_asset_ids=(self.asset_a,),
                    ),
                ),
                created_at=datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone(timedelta(hours=5))),
            )

    def test_outcomes_comparison_and_recommendation_enforce_unverified_and_truncation_safety(self) -> None:
        summary = AssessmentRiskSummary(
            assessment_id=self.asm_id,
            summary_id="m13-assessment-summary:abc",
        )
        action = MitigationAction(
            assessment_id=self.asm_id,
            action_type=MitigationActionType.ISOLATE_ASSET,
            label="Isolate jump host",
            target_asset_ids=(self.asset_a,),
        )
        scenario = DomainMitigationScenario(
            assessment_id=self.asm_id,
            name="Isolate",
            actions=(action,),
            created_at=self.now,
        )

        # Truncated enumeration cannot claim NO_LONGER_REACHABLE
        with self.assertRaises(InvalidMitigationScenarioError):
            TargetMitigationOutcome(
                target_node_id=self.asset_b,
                target_asset_id=self.asset_b,
                baseline_reachable=True,
                mitigated_status=TargetReachabilityStatus.NO_LONGER_REACHABLE,
                enumeration_complete=False,
            )

        target_ok = TargetMitigationOutcome(
            target_node_id=self.asset_b,
            target_asset_id=self.asset_b,
            baseline_reachable=True,
            mitigated_status=TargetReachabilityStatus.REACHABILITY_UNKNOWN,
            eliminated_baseline_path_ids=(self.path_id,),
            enumeration_complete=False,
        )

        with self.assertRaises(InvalidMitigationScenarioError):
            DomainMitigationComparison(
                assessment_id=self.asm_id,
                scenario=scenario,
                baseline_summary=summary,
                mitigated_summary=summary,
                target_outcomes=(target_ok,),
                mitigated_enumeration_complete=False,
                verification_status=VerificationStatus.VERIFIED,
            )

        comp = DomainMitigationComparison(
            assessment_id=self.asm_id,
            scenario=scenario,
            baseline_summary=summary,
            mitigated_summary=summary,
            target_outcomes=(target_ok,),
            eliminated_path_ids=(self.path_id,),
            mitigated_enumeration_complete=False,
            warnings=("Mitigated enumeration truncated at max_paths",),
        )
        self.assertTrue(comp.comparison_id.startswith("m14-comparison:"))
        self.assertEqual(comp.verification_status, VerificationStatus.UNVERIFIED)
        self.assertIn("no real system configuration", comp.simulation_disclaimer.lower())

        rec = RemediationRecommendation(
            rank=1,
            action=action,
            technical_peak_reduction=40.0,
            business_peak_reduction=20.0,
            paths_eliminated_or_blocked=1,
            comparison=comp,
        )
        self.assertTrue(rec.recommendation_id.startswith("m14-recommendation:"))
        self.assertEqual(rec.verification_status, VerificationStatus.UNVERIFIED)

        with self.assertRaises(InvalidMitigationScenarioError):
            RemediationRecommendation(
                rank=1,
                action=action,
                technical_peak_reduction=40.0,
                business_peak_reduction=20.0,
                paths_eliminated_or_blocked=1,
                comparison=comp,
                verification_status=VerificationStatus.VERIFIED,
            )


class M14Stage1GroupingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
        self.asm_id = _u()
        self.other_asm_id = _u()
        self.path_a = _u()
        self.path_b = _u()

    def test_group_prevents_double_counting_and_retains_all_scores(self) -> None:
        # One logical path supplied with multiple views: must group into ONE LogicalPathRiskGroup.
        s_pu = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=65.0,
            tech_max=65.0,
        )
        s_inc = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_INCOMPLETE,
        )
        s_other = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_b,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=45.0,
            tech_max=45.0,
        )

        grouped = group_path_scores_by_logical_path(
            [s_inc, s_pu, s_other], assessment_id=self.asm_id
        )
        self.assertEqual(len(grouped), 2)
        grp_a = grouped[(self.asm_id, self.path_a)]
        self.assertEqual(len(grp_a.all_scores), 2)
        self.assertIn(s_pu, grp_a.all_scores)
        self.assertIn(s_inc, grp_a.all_scores)
        # Revision 7 precedence: POTENTIAL_INCOMPLETE > POTENTIAL_UNVERIFIED
        self.assertEqual(grp_a.dominant_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertFalse(grp_a.has_positive_numeric_risk)

        grp_b = grouped[(self.asm_id, self.path_b)]
        self.assertEqual(grp_b.dominant_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertTrue(grp_b.has_positive_numeric_risk)

    def test_revision7_lifecycle_precedence_and_positive_risk_isolation(self) -> None:
        self.assertEqual(
            REVISION7_VIEW_PRECEDENCE,
            (
                RiskView.REJECTED,
                RiskView.SCENARIO,
                RiskView.BLOCKED,
                RiskView.STRUCTURAL,
                RiskView.POTENTIAL_INCOMPLETE,
                RiskView.POTENTIAL_UNVERIFIED,
            ),
        )
        s_acc = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.ACCEPTED,
            tech_min=80.0,
            tech_max=80.0,
            accepted_eligible=True,
        )
        s_rej = _make_path_score(
            assessment_id=self.asm_id, path_id=self.path_a, view=RiskView.REJECTED
        )
        s_scen = _make_path_score(
            assessment_id=self.asm_id, path_id=self.path_a, view=RiskView.SCENARIO
        )
        s_blk = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.BLOCKED,
            tech_min=0.0,
            tech_max=0.0,
        )
        s_str = _make_path_score(
            assessment_id=self.asm_id, path_id=self.path_a, view=RiskView.STRUCTURAL
        )
        s_inc = _make_path_score(
            assessment_id=self.asm_id, path_id=self.path_a, view=RiskView.POTENTIAL_INCOMPLETE
        )
        s_pu = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=70.0,
            tech_max=70.0,
        )
        s_pu_unknown = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=None,
            tech_max=None,
        )

        self.assertEqual(select_dominant_path_score([s_pu, s_rej]).score_view, RiskView.REJECTED)
        self.assertEqual(select_dominant_path_score([s_pu, s_scen]).score_view, RiskView.SCENARIO)
        self.assertEqual(select_dominant_path_score([s_pu, s_blk]).score_view, RiskView.BLOCKED)
        self.assertEqual(select_dominant_path_score([s_pu, s_str]).score_view, RiskView.STRUCTURAL)
        self.assertEqual(select_dominant_path_score([s_pu, s_inc]).score_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(select_dominant_path_score([s_rej, s_acc]).score_view, RiskView.ACCEPTED)

        self.assertTrue(is_positive_numeric_risk(s_acc))
        self.assertTrue(is_positive_numeric_risk(s_pu))
        self.assertFalse(is_positive_numeric_risk(s_pu_unknown))
        self.assertFalse(is_positive_numeric_risk(s_blk))
        self.assertFalse(is_positive_numeric_risk(s_str))
        self.assertFalse(is_positive_numeric_risk(s_inc))
        self.assertFalse(is_positive_numeric_risk(s_scen))
        self.assertFalse(is_positive_numeric_risk(s_rej))

    def test_grouping_rejects_invalid_duplicate_and_cross_assessment_scores(self) -> None:
        s_trans = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=50.0,
            tech_max=50.0,
            subject_type="transition",
        )
        with self.assertRaises(UnsupportedMitigationScoreError):
            group_path_scores_by_logical_path([s_trans], assessment_id=self.asm_id)

        s_cross = _make_path_score(
            assessment_id=self.other_asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=50.0,
            tech_max=50.0,
        )
        with self.assertRaises(CrossAssessmentMitigationError):
            group_path_scores_by_logical_path([s_cross], assessment_id=self.asm_id)

        s_dup1 = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=50.0,
            tech_max=50.0,
        )
        s_dup2 = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.POTENTIAL_UNVERIFIED,
            tech_min=60.0,
            tech_max=60.0,
        )
        with self.assertRaises(DuplicatePathGroupError):
            group_path_scores_by_logical_path([s_dup1, s_dup2], assessment_id=self.asm_id)

        # ACCEPTED with accepted_eligible=False must be rejected rather than silently accepted
        s_ineligible_acc = _make_path_score(
            assessment_id=self.asm_id,
            path_id=self.path_a,
            view=RiskView.ACCEPTED,
            tech_min=50.0,
            tech_max=50.0,
            accepted_eligible=False,
        )
        with self.assertRaises(UnsupportedMitigationScoreError):
            group_path_scores_by_logical_path([s_ineligible_acc], assessment_id=self.asm_id)

        # Inconsistent LogicalPathRiskGroup direct construction rejected
        s_rej = _make_path_score(assessment_id=self.asm_id, path_id=self.path_a, view=RiskView.REJECTED)
        with self.assertRaises(InvalidMitigationScenarioError):
            LogicalPathRiskGroup(
                assessment_id=self.asm_id,
                path_id=self.path_a,
                dominant_view=RiskView.POTENTIAL_UNVERIFIED,
                dominant_score=s_dup1,
                all_scores=(s_dup1, s_rej),
                has_positive_numeric_risk=True,
            )

    def test_integration_with_real_m13_v2_path_scoring(self) -> None:
        asm = Assessment(
            record_id=self.asm_id,
            name="M14 Stage 1 M13 Integration",
            authorization_scope=("10.0.0.0/24",),
            operator="tester",
            created_at=self.now,
        )
        a1 = Asset(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Entry",
            criticality="medium",
            tags=("entry_point",),
        )
        a2 = Asset(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Target",
            criticality="critical",
            tags=("protected_target",),
        )
        h1 = Host(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_id=a1.record_id,
            hostname="entry.local",
            platform_family="linux",
        )
        h2 = Host(
            record_id=_u(),
            assessment_id=self.asm_id,
            asset_id=a2.record_id,
            hostname="db.local",
            platform_family="linux",
        )
        ev = Evidence(
            evidence_id=_u(),
            assessment_id=self.asm_id,
            source_type="nmap",
            collected_at=self.now,
            digest="a" * 64,
            content_ref="file://scan.xml",
        )
        obs = Observation(
            observation_id=_u(),
            assessment_id=self.asm_id,
            asset_id=a2.record_id,
            observation_type="port_state",
            observed_value=FrozenDict({"port": 22, "protocol": "tcp", "state": "open"}),
            provenance_source="nmap",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=(ev.evidence_id,),
        )
        finding = Finding(
            finding_id=_u(),
            assessment_id=self.asm_id,
            subject_asset_ids=(a2.record_id,),
            title="SSH Exposure",
            explanation="OpenSSH vulnerable",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            created_at=self.now,
            supporting_observation_ids=(obs.observation_id,),
            evidence_ids=(ev.evidence_id,),
            severity="high",
            finding_type="vulnerability",
        )
        trans = AttackTransition(
            transition_id=_u(),
            assessment_id=self.asm_id,
            source_asset_id=a1.record_id,
            target_asset_id=a2.record_id,
            label="SSH Exploit",
            condition="network_reachable and not firewall_blocked",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.HIGH,
            finding_ids=(finding.finding_id,),
            evidence_ids=(ev.evidence_id,),
        )
        proj = GraphProjection.project(
            assessment=asm,
            assets=(a1, a2),
            hosts=(h1, h2),
            observations=(obs,),
            evidence=(ev,),
            findings=(finding,),
            transitions=(trans,),
            granularity=ProjectionGranularity.HOST,
        )
        hop = PathHop(
            source_node_id=a1.record_id,
            target_node_id=a2.record_id,
            representative_transition=trans,
            supporting_findings=(finding,),
            supporting_evidence=(ev,),
        )
        path = TraceableAttackPath(
            path_id=self.path_a,
            assessment_id=self.asm_id,
            node_ids=(a1.record_id, a2.record_id),
            hops=(hop,),
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=False,
            path_verified=False,
        )

        policy = RiskScoringPolicy("m13-default", "m13-v2")
        t_scores = score_transition(
            trans,
            endpoint_role="target",
            assets=(a1, a2),
            hosts=(h1, h2),
            services=(),
            findings=(finding,),
            observations=(obs,),
            evidence=(ev,),
            projection=proj,
            policy=policy,
            as_of=self.now,
        )
        p_scores = score_attack_path(
            path,
            projection=proj,
            transition_scores=t_scores,
            policy=policy,
            as_of=self.now,
        )
        grouped = group_path_scores_by_logical_path(p_scores, assessment_id=self.asm_id)
        self.assertEqual(len(grouped), 1)
        grp = grouped[(self.asm_id, self.path_a)]
        self.assertEqual(grp.dominant_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertTrue(grp.has_positive_numeric_risk)


if __name__ == "__main__":
    unittest.main()
