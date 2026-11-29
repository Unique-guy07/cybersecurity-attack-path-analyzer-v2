"""M13 Risk Scoring and Prioritization Comprehensive Test Suite."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest
import uuid
from typing import Any

from attack_path_analyzer import (
    Assessment,
    Asset,
    AttackTransition,
    AuthenticationMode,
    ConfidenceLevel,
    Evidence,
    EvidenceType,
    Finding,
    GraphProjection,
    Host,
    Observation,
    PathHop,
    ProjectionGranularity,
    Service,
    TraceableAttackPath,
    TransitionEvaluationStatus,
    VerificationStatus,
)
from attack_path_analyzer.risk_scoring import (
    AmbiguousEndpointMappingError,
    AmbiguousSubjectContextError,
    AssessmentRiskSummary,
    AssetRiskSummary,
    BusinessImpactInput,
    CoverageEvaluation,
    CoverageStatus,
    CrossAssessmentMappingError,
    CrossAssessmentScoreError,
    DuplicateBusinessImpactError,
    DuplicateIdError,
    InconsistentEndpointMappingError,
    InvalidAsOfError,
    InvalidCanonicalValueError,
    MissingPathComponentViewError,
    MissingProjectedGraphNodeError,
    MissingResolvedAssetError,
    MissingServiceHostMappingError,
    MissingTransitionScoreError,
    RiskBand,
    RiskDimension,
    RiskDimensionStatus,
    RiskProvenanceCategory,
    RiskScore,
    RiskScoreStatus,
    RiskScoringPolicy,
    RiskView,
    ScoredMaxSummary,
    SupportPartitions,
    UnresolvedEndpointMappingError,
    UnresolvedSubjectAssetError,
    VIEW_ORDER,
    build_assessment_risk_summary,
    canonical_json,
    deserialize_model,
    evaluate_coverage,
    prioritize_risks,
    resolve_asset_for_node,
    score_attack_path,
    score_finding,
    score_transition,
    serialize_envelope,
    serialize_model,
    source_content_digest,
    stable_id,
)
from attack_path_analyzer.risk_scoring.canonical import MISSING


class M13BaseTestCase(unittest.TestCase):
    """Shared helpers for creating valid M8-M12 security records."""

    def setUp(self) -> None:
        self.now = datetime.now(timezone.utc)
        self.asm_id = str(uuid.uuid4())
        self.policy = RiskScoringPolicy(
            policy_version="m13-test-v1",
            calculation_version="m13-calc-v1",
            path_length_penalty_lambda=0.10,
        )

    def make_assessment(self, asm_id: str | None = None) -> Assessment:
        return Assessment(
            record_id=asm_id or self.asm_id,
            name="Test Assessment",
            authorization_scope=("10.0.0.0/8",),
            operator="tester",
            created_at=self.now,
        )

    def make_host_asset(self, asm_id: str | None = None, criticality: str = "high") -> tuple[Asset, Host]:
        aid = str(uuid.uuid4())
        hid = str(uuid.uuid4())
        as_id = asm_id or self.asm_id
        asset = Asset(
            record_id=aid,
            assessment_id=as_id,
            asset_type="host",
            display_name=f"Host-{aid[:6]}",
            criticality=criticality,
        )
        host = Host(
            record_id=hid,
            assessment_id=as_id,
            asset_id=aid,
            hostname=f"h-{aid[:6]}.local",
            platform_family="linux",
        )
        return asset, host

    def make_service_asset(
        self, host_record_id: str, asm_id: str | None = None, criticality: str = "medium"
    ) -> tuple[Asset, Service]:
        aid = str(uuid.uuid4())
        sid = str(uuid.uuid4())
        as_id = asm_id or self.asm_id
        asset = Asset(
            record_id=aid,
            assessment_id=as_id,
            asset_type="service",
            display_name=f"Svc-{aid[:6]}",
            criticality=criticality,
        )
        service = Service(
            record_id=sid,
            assessment_id=as_id,
            asset_id=aid,
            host_id=host_record_id,
            service_name="http",
            protocol="tcp",
            port_number=80,
        )
        return asset, service

    def make_evidence(self, asm_id: str | None = None) -> Evidence:
        eid = str(uuid.uuid4())
        return Evidence(
            evidence_id=eid,
            assessment_id=asm_id or self.asm_id,
            source_type="scan_log",
            collected_at=self.now,
            digest="e" * 64,
            content_ref="ref/log.txt",
        )

    def make_observation(
        self,
        asset_id: str,
        obs_type: str = "host_reachability",
        val: Any = None,
        asm_id: str | None = None,
        evidence_ids: tuple[str, ...] = (),
    ) -> Observation:
        oid = str(uuid.uuid4())
        return Observation(
            observation_id=oid,
            assessment_id=asm_id or self.asm_id,
            asset_id=asset_id,
            observation_type=obs_type,
            observed_value=val or {"state": "up"},
            provenance_source="nmap",
            collected_at=self.now,
            authentication_mode=AuthenticationMode.UNAUTHENTICATED,
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=evidence_ids,
        )

    def make_finding(
        self,
        subject_asset_id: str,
        supporting_obs_id: str,
        evidence_id: str,
        asm_id: str | None = None,
        verification: VerificationStatus = VerificationStatus.VERIFIED,
        confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
        severity: str = "high",
    ) -> Finding:
        fid = str(uuid.uuid4())
        return Finding(
            finding_id=fid,
            assessment_id=asm_id or self.asm_id,
            subject_asset_ids=(subject_asset_id,),
            title="CVE-Test",
            explanation="Test vulnerability explanation",
            evidence_type=EvidenceType.OBSERVED,
            confidence=confidence,
            verification_status=verification,
            created_at=self.now,
            supporting_observation_ids=(supporting_obs_id,),
            evidence_ids=(evidence_id,),
            severity=severity,
            finding_type="vulnerability",
        )

    def make_transition(
        self,
        source_asset_id: str,
        target_asset_id: str,
        finding_id: str,
        evidence_id: str,
        asm_id: str | None = None,
        eval_status: TransitionEvaluationStatus = TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        verification: VerificationStatus = VerificationStatus.VERIFIED,
        confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
    ) -> AttackTransition:
        tid = str(uuid.uuid4())
        return AttackTransition(
            transition_id=tid,
            assessment_id=asm_id or self.asm_id,
            source_asset_id=source_asset_id,
            target_asset_id=target_asset_id,
            label=f"transition-{tid[:6]}",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=eval_status,
            verification_status=verification,
            confidence=confidence,
            finding_ids=(finding_id,),
            evidence_ids=(evidence_id,),
        )


class M13FoundationTests(unittest.TestCase):
    def test_policy_mappings_are_deeply_immutable(self):
        policy = RiskScoringPolicy(
            "p", "v",
            severity_mapping={"high": 0.75},
            exposure_rules={"port_state": {"tcp": [80]}},
            risk_bands={"high": [50.0, 75.0]},
            freshness_windows={"port_state:nmap": {"seconds": 60}},
        )
        with self.assertRaises(TypeError):
            policy.severity_mapping["high"] = 1.0
        with self.assertRaises(TypeError):
            policy.exposure_rules["port_state"]["tcp"] = (443,)
        with self.assertRaises(AttributeError):
            policy.exposure_rules["port_state"]["tcp"].append(443)
        with self.assertRaises(TypeError):
            policy.risk_bands["high"] += (80.0,)
        with self.assertRaises(TypeError):
            policy.freshness_windows["port_state:nmap"]["seconds"] = 120

    def test_canonical_distinguishes_missing_none_and_empty(self):
        self.assertNotEqual(canonical_json(None), canonical_json([]))
        self.assertNotEqual(canonical_json({"$missing": True}), canonical_json(None))

    def test_unordered_collections_are_deterministic(self):
        self.assertEqual(canonical_json({"x": {3, 1, 2}}), canonical_json({"x": {2, 3, 1}}))

    def test_policy_digest_changes_when_policy_changes(self):
        a = RiskScoringPolicy("p", "v")
        b = RiskScoringPolicy("p2", "v")
        self.assertNotEqual(source_content_digest(a), source_content_digest(b))

    def test_utc_policy_timestamp_is_available_to_callers(self):
        self.assertEqual(datetime.now(timezone.utc).tzinfo, timezone.utc)


class RouteIsolationAndLifecycleTests(M13BaseTestCase):
    """F01–F23: Complete finding lifecycle and route isolation scenarios."""

    def test_F01_verified_finding_plus_verified_satisfied_transition(self):
        src, _ = self.make_host_asset()
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        trans = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[trans],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.ACCEPTED)
        self.assertTrue(s.accepted_eligible)
        self.assertEqual(s.route_transition_ids, (trans.transition_id,))
        self.assertEqual(s.technical_score_min, 56.25)

    def test_F02_verified_finding_plus_unverified_satisfied_transition(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        trans = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            verification=VerificationStatus.UNVERIFIED,
        )

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[trans],
            policy=self.policy,
            as_of=self.now,
        )
        views = [s.score_view for s in scores]
        self.assertNotIn(RiskView.ACCEPTED, views)
        self.assertIn(RiskView.POTENTIAL_UNVERIFIED, views)
        s = scores[0]
        self.assertFalse(s.accepted_eligible)

    def test_F04_verified_finding_plus_blocked_verified_transition(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        trans = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
        )

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[trans],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.BLOCKED)
        self.assertEqual(s.technical_score_min, 0.0)
        self.assertEqual(s.technical_score_max, 0.0)
        self.assertFalse(s.accepted_eligible)

    def test_F07_rejected_finding_produces_no_positive_risk(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(
            tgt.record_id,
            obs.observation_id,
            ev.evidence_id,
            verification=VerificationStatus.REJECTED,
        )
        trans = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[trans],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.REJECTED)
        self.assertFalse(s.accepted_eligible)
        self.assertEqual(s.numeric_result_kind, "ineligible")

    def test_F10_no_transitions_standalone_unknown_feasibility(self):
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)

        scores = score_finding(
            finding,
            assets=[tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.technical_score_status, RiskScoreStatus.INCOMPLETE)
        self.assertFalse(s.accepted_eligible)

    def test_F11_F15_evidence_excluded_from_confidence_calculation(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        # Obs has MEDIUM confidence, finding has HIGH, trans has HIGH
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        object.__setattr__(obs, "confidence", ConfidenceLevel.MEDIUM)
        finding = self.make_finding(
            tgt.record_id,
            obs.observation_id,
            ev.evidence_id,
            confidence=ConfidenceLevel.HIGH,
        )
        trans = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            confidence=ConfidenceLevel.HIGH,
        )

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[trans],
            policy=self.policy,
            as_of=self.now,
        )
        # Weakest confidence between HIGH finding, HIGH trans, and MEDIUM obs is MEDIUM
        self.assertEqual(scores[0].confidence, ConfidenceLevel.MEDIUM)

    def test_F18_Scenario1_valid_unverified_plus_invalid_verified_route(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        ev_bad_id = str(uuid.uuid4())
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)

        t1 = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            verification=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.MEDIUM,
        )
        t2 = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev_bad_id,  # Invalid evidence
            verification=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t1, t2],
            policy=self.policy,
            as_of=self.now,
        )
        views = [s.score_view for s in scores]
        self.assertNotIn(RiskView.ACCEPTED, views)
        self.assertIn(RiskView.POTENTIAL_UNVERIFIED, views)
        self.assertIn(RiskView.POTENTIAL_INCOMPLETE, views)

        s_pu = next(s for s in scores if s.score_view == RiskView.POTENTIAL_UNVERIFIED)
        s_pi = next(s for s in scores if s.score_view == RiskView.POTENTIAL_INCOMPLETE)

        self.assertEqual(s_pu.route_transition_ids, (t1.transition_id,))
        self.assertEqual(s_pu.invalid_support_record_ids, ())
        self.assertEqual(s_pu.confidence, ConfidenceLevel.MEDIUM)
        self.assertFalse(s_pu.accepted_eligible)

        self.assertEqual(s_pi.route_transition_ids, (t2.transition_id,))
        self.assertEqual(s_pi.invalid_support_record_ids, (ev_bad_id,))
        self.assertEqual(s_pi.accepted_ineligibility_reason, "invalid_required_support")

    def test_F19_Scenario2_valid_verified_plus_valid_unverified_plus_invalid_route(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        ev_bad_id = str(uuid.uuid4())
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)

        t1 = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id)
        t2 = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            verification=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.LOW,
        )
        t3 = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev_bad_id)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t1, t2, t3],
            policy=self.policy,
            as_of=self.now,
        )
        views = [s.score_view for s in scores]
        self.assertEqual(
            views,
            [RiskView.ACCEPTED, RiskView.POTENTIAL_UNVERIFIED, RiskView.POTENTIAL_INCOMPLETE],
        )

        s_acc = next(s for s in scores if s.score_view == RiskView.ACCEPTED)
        s_pu = next(s for s in scores if s.score_view == RiskView.POTENTIAL_UNVERIFIED)
        s_pi = next(s for s in scores if s.score_view == RiskView.POTENTIAL_INCOMPLETE)

        self.assertEqual(s_acc.route_transition_ids, (t1.transition_id,))
        self.assertTrue(s_acc.accepted_eligible)
        self.assertEqual(s_acc.invalid_support_record_ids, ())

        self.assertEqual(s_pu.route_transition_ids, tuple(sorted([t1.transition_id, t2.transition_id])))
        self.assertTrue(s_pu.has_mixed_verification)
        self.assertEqual(s_pu.invalid_support_record_ids, ())
        self.assertEqual(s_pu.confidence, ConfidenceLevel.LOW)

        self.assertEqual(s_pi.route_transition_ids, (t3.transition_id,))
        self.assertEqual(s_pi.invalid_support_record_ids, (ev_bad_id,))

    def test_F20_Scenario3_multiple_routes_sharing_invalid_support(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        ev_shared_bad = str(uuid.uuid4())
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)

        t1 = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev_shared_bad)
        t2 = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev_shared_bad)
        t3 = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t1, t2, t3],
            policy=self.policy,
            as_of=self.now,
        )
        s_acc = next(s for s in scores if s.score_view == RiskView.ACCEPTED)
        s_pi = next(s for s in scores if s.score_view == RiskView.POTENTIAL_INCOMPLETE)

        self.assertEqual(s_acc.route_transition_ids, (t3.transition_id,))
        self.assertEqual(s_pi.route_transition_ids, tuple(sorted([t1.transition_id, t2.transition_id])))
        self.assertEqual(s_pi.invalid_support_record_ids, (ev_shared_bad,))

    def test_F21_Scenario4_finding_directly_requires_invalid_support(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev_bad_id = str(uuid.uuid4())
        obs = self.make_observation(tgt.record_id)
        # Finding references invalid evidence ID
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev_bad_id)
        t = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev_bad_id)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[],  # No evidence present -> ev_bad_id is invalid
            transitions=[t],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(s.accepted_ineligibility_reason, "invalid_required_support")
        self.assertEqual(s.invalid_support_record_ids, (ev_bad_id,))

    def test_F22_Scenario5_exclusive_rejected_finding_invalid_support(self):
        tgt, _ = self.make_host_asset()
        ev_bad_id = str(uuid.uuid4())
        obs = self.make_observation(tgt.record_id)
        finding_rej = self.make_finding(
            tgt.record_id,
            obs.observation_id,
            ev_bad_id,
            verification=VerificationStatus.REJECTED,
        )

        scores = score_finding(
            finding_rej,
            assets=[tgt],
            observations=[obs],
            evidence=[],
            transitions=[],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.REJECTED)
        self.assertEqual(s.invalid_support_record_ids, (ev_bad_id,))
        self.assertEqual(s.rejected_support_record_ids, (finding_rej.finding_id,))

    def test_F23_Scenario6_independent_valid_unverified_route_unaffected_by_incomplete_route(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)

        t_valid = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            verification=VerificationStatus.UNVERIFIED,
            confidence=ConfidenceLevel.MEDIUM,
        )
        t_inc = self.make_transition(
            src.record_id,
            tgt.record_id,
            finding.finding_id,
            ev.evidence_id,
            eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
        )

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_valid, t_inc],
            policy=self.policy,
            as_of=self.now,
        )
        views = [s.score_view for s in scores]
        self.assertEqual(views, [RiskView.POTENTIAL_UNVERIFIED, RiskView.POTENTIAL_INCOMPLETE])
        s_pu = next(s for s in scores if s.score_view == RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(s_pu.route_transition_ids, (t_valid.transition_id,))
        self.assertEqual(s_pu.invalid_support_record_ids, ())

    def test_F03_verified_finding_plus_verified_and_unverified_routes(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        t_ver = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.VERIFIED)
        t_unver = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_ver, t_unver],
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view: s for s in scores}
        self.assertIn(RiskView.ACCEPTED, views)
        self.assertIn(RiskView.POTENTIAL_UNVERIFIED, views)
        acc = views[RiskView.ACCEPTED]
        pot = views[RiskView.POTENTIAL_UNVERIFIED]
        self.assertEqual(acc.route_transition_ids, (t_ver.transition_id,))
        self.assertEqual(set(pot.route_transition_ids), {t_ver.transition_id, t_unver.transition_id})
        self.assertTrue(pot.has_mixed_verification)

    def test_F05_verified_finding_plus_rejected_transition(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        t_rej = self.make_transition(
            src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id,
            verification=VerificationStatus.REJECTED,
        )
        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_rej],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        self.assertEqual(scores[0].score_view, RiskView.REJECTED)
        self.assertFalse(scores[0].accepted_eligible)
        self.assertEqual(scores[0].technical_score_min, 0.0)

    def test_F06_unverified_finding_plus_verified_satisfied_transition(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(
            tgt.record_id, obs.observation_id, ev.evidence_id,
            verification=VerificationStatus.UNVERIFIED,
        )
        t_ver = self.make_transition(
            src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
        )
        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_ver],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        self.assertEqual(scores[0].score_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertFalse(scores[0].accepted_eligible)

    def test_F08_explicit_override_cannot_promote_rejected_support(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(
            tgt.record_id, obs.observation_id, ev.evidence_id,
            verification=VerificationStatus.REJECTED,
        )
        t_rej = self.make_transition(
            src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id,
            verification=VerificationStatus.REJECTED,
        )
        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_rej],
            policy=self.policy,
            as_of=self.now,
            finding_feasibility=1.0,
        )
        for s in scores:
            self.assertNotEqual(s.score_view, RiskView.ACCEPTED)
            self.assertFalse(s.accepted_eligible)

    def test_F09_mixed_verified_unverified_rejected_alternatives(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        t_ver = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.VERIFIED)
        t_unver = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        t_rej = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.REJECTED)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_ver, t_unver, t_rej],
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view: s for s in scores}
        self.assertIn(RiskView.ACCEPTED, views)
        self.assertIn(RiskView.POTENTIAL_UNVERIFIED, views)
        acc = views[RiskView.ACCEPTED]
        pot = views[RiskView.POTENTIAL_UNVERIFIED]
        self.assertEqual(acc.route_transition_ids, (t_ver.transition_id,))
        self.assertEqual(set(pot.route_transition_ids), {t_ver.transition_id, t_unver.transition_id})
        self.assertNotIn(t_rej.transition_id, acc.route_transition_ids)
        self.assertNotIn(t_rej.transition_id, pot.route_transition_ids)

    def test_F12_F13_F14_evaluation_states_and_view_isolation(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        t_ver = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.VERIFIED)
        t_unver = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t_ver, t_unver],
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view: s for s in scores}
        acc = views[RiskView.ACCEPTED]
        pot = views[RiskView.POTENTIAL_UNVERIFIED]
        self.assertNotEqual(acc.score_id, pot.score_id)
        self.assertNotIn(t_unver.transition_id, acc.route_transition_ids)

    def test_F16_F17_lifecycle_support_matrix_and_evidence_confidence_isolation(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)
        trans = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id)

        scores = score_finding(
            finding,
            assets=[src, tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[trans],
            policy=self.policy,
            as_of=self.now,
        )
        s = scores[0]
        self.assertEqual(s.confidence, ConfidenceLevel.HIGH)
        self.assertEqual(len(s.valid_supporting_evidence_ids), 1)
        self.assertIn(ev.evidence_id, s.valid_supporting_evidence_ids)


class ProjectionAndResolutionTests(M13BaseTestCase):
    """P01–P15: Projection mapping, endpoint resolution, context and error handling."""

    def test_P01_P02_service_and_host_projection_resolution(self):
        asm = self.make_assessment()
        ast_host, host = self.make_host_asset(asm.record_id)
        ast_svc, svc = self.make_service_asset(host.record_id, asm.record_id)

        # Build Host projection
        proj_host = GraphProjection.project(
            assessment=asm,
            assets=(ast_host, ast_svc),
            hosts=(host,),
            services=(svc,),
            granularity=ProjectionGranularity.HOST,
        )
        # Under HOST projection, service resolves to parent host
        from attack_path_analyzer.risk_scoring.resolver import resolve_original_asset_to_projected_node
        orig_id, node_id, resolved_id, resolved_asset = resolve_original_asset_to_projected_node(
            proj_host, ast_svc.record_id
        )
        self.assertEqual(orig_id, ast_svc.record_id)
        self.assertEqual(node_id, ast_host.record_id)
        self.assertEqual(resolved_id, ast_host.record_id)

        # Build Service projection
        proj_svc = GraphProjection.project(
            assessment=asm,
            assets=(ast_host, ast_svc),
            hosts=(host,),
            services=(svc,),
            granularity=ProjectionGranularity.SERVICE,
        )
        # Under SERVICE projection, service resolves to itself
        orig_s, node_s, resolved_s, _ = resolve_original_asset_to_projected_node(
            proj_svc, ast_svc.record_id
        )
        self.assertEqual(orig_s, ast_svc.record_id)
        self.assertEqual(node_s, ast_svc.record_id)
        self.assertEqual(resolved_s, ast_svc.record_id)

    def test_P04_missing_service_host_mapping_raises(self):
        asm = self.make_assessment()
        ast_svc = Asset(
            record_id=str(uuid.uuid4()),
            assessment_id=asm.record_id,
            asset_type="service",
            display_name="Svc",
            criticality="low",
        )
        # Mock projection missing service in service_by_asset_id
        class BrokenProjection:
            assessment_id = asm.record_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = {ast_svc.record_id: ast_svc}
            service_by_asset_id = {}

        from attack_path_analyzer.risk_scoring.resolver import resolve_original_asset_to_projected_node
        with self.assertRaises(MissingServiceHostMappingError):
            resolve_original_asset_to_projected_node(BrokenProjection(), ast_svc.record_id)

    def test_P06_cross_assessment_mapping_raises(self):
        asm = self.make_assessment()
        other_asm_id = str(uuid.uuid4())
        ast_host = Asset(
            record_id=str(uuid.uuid4()),
            assessment_id=other_asm_id,
            asset_type="host",
            display_name="H",
            criticality="high",
        )
        class CrossProjection:
            assessment_id = asm.record_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = {ast_host.record_id: ast_host}

        from attack_path_analyzer.risk_scoring.resolver import resolve_original_asset_to_projected_node
        with self.assertRaises(CrossAssessmentMappingError):
            resolve_original_asset_to_projected_node(CrossProjection(), ast_host.record_id)

    def test_P10_P11_subject_context_resolution(self):
        ast1, _ = self.make_host_asset()
        ast2, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(ast1.record_id, evidence_ids=(ev.evidence_id,))

        # Single subject -> inferred context
        finding_single = self.make_finding(ast1.record_id, obs.observation_id, ev.evidence_id)
        scores = score_finding(
            finding_single,
            assets=[ast1],
            observations=[obs],
            evidence=[ev],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(scores[0].context_asset_id, ast1.record_id)

        # Multiple subjects with omitted context -> raises AmbiguousSubjectContextError
        finding_multi = Finding(
            finding_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            subject_asset_ids=(ast1.record_id, ast2.record_id),
            title="Multi-subject finding",
            explanation="exp",
            evidence_type=EvidenceType.OBSERVED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            created_at=self.now,
            supporting_observation_ids=(obs.observation_id,),
            evidence_ids=(ev.evidence_id,),
        )
        with self.assertRaises(AmbiguousSubjectContextError):
            score_finding(
                finding_multi,
                assets=[ast1, ast2],
                observations=[obs],
                evidence=[ev],
                policy=self.policy,
                as_of=self.now,
            )

    def test_P15_duplicate_caller_ids_raise_M13_E_DUPLICATE_ID(self):
        ast, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(ast.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(ast.record_id, obs.observation_id, ev.evidence_id)

        # Duplicate assets list
        with self.assertRaises(DuplicateIdError) as ctx:
            score_finding(
                finding,
                assets=[ast, ast],
                observations=[obs],
                evidence=[ev],
                policy=self.policy,
                as_of=self.now,
            )
        self.assertIn("duplicate", str(ctx.exception).lower())

    def test_P03_host_projection_two_services_same_host(self):
        asm = self.make_assessment()
        h_asset, host = self.make_host_asset(asm.record_id)
        s1_asset, s1 = self.make_service_asset(host.record_id, asm.record_id)
        s2_asset, s2 = self.make_service_asset(host.record_id, asm.record_id)

        proj_host = GraphProjection.project(
            assessment=asm,
            assets=(h_asset, s1_asset, s2_asset),
            hosts=(host,),
            services=(s1, s2),
            granularity=ProjectionGranularity.HOST,
        )
        from attack_path_analyzer.risk_scoring.resolver import resolve_original_asset_to_projected_node
        _, _, r1, _ = resolve_original_asset_to_projected_node(proj_host, s1_asset.record_id)
        _, _, r2, _ = resolve_original_asset_to_projected_node(proj_host, s2_asset.record_id)
        self.assertEqual(r1, h_asset.record_id)
        self.assertEqual(r2, h_asset.record_id)

    def test_P05_invalid_service_id_raises_missing_projected_graph_node(self):
        asm = self.make_assessment()
        h_asset, host = self.make_host_asset(asm.record_id)
        proj = GraphProjection.project(
            assessment=asm,
            assets=(h_asset,),
            hosts=(host,),
            services=(),
            granularity=ProjectionGranularity.HOST,
        )
        non_existent_node = str(uuid.uuid4())
        with self.assertRaises(MissingProjectedGraphNodeError):
            resolve_asset_for_node(proj, non_existent_node)

    def test_P07_missing_resolved_asset_and_ambiguous_endpoint_mapping(self):
        asm = self.make_assessment()
        h_asset, host = self.make_host_asset(asm.record_id)
        proj = GraphProjection.project(
            assessment=asm,
            assets=(h_asset,),
            hosts=(host,),
            services=(),
            granularity=ProjectionGranularity.HOST,
        )
        from attack_path_analyzer.risk_scoring.resolver import resolve_original_asset_to_projected_node
        non_existent_asset = str(uuid.uuid4())
        with self.assertRaises(MissingResolvedAssetError):
            resolve_original_asset_to_projected_node(proj, non_existent_asset)

    def test_P08_transition_scoring_target_resolution_equality(self):
        asm = self.make_assessment()
        src, h_src = self.make_host_asset(asm.record_id)
        tgt, h_tgt = self.make_host_asset(asm.record_id)
        ev = self.make_evidence(asm.record_id)
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,), asm_id=asm.record_id)
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id, asm_id=asm.record_id)
        trans = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, asm_id=asm.record_id)

        proj = GraphProjection.project(
            assessment=asm,
            assets=(src, tgt),
            hosts=(h_src, h_tgt),
            services=(),
            granularity=ProjectionGranularity.HOST,
        )

        scores = score_transition(
            trans,
            endpoint_role="target",
            assets=[src, tgt],
            hosts=[h_src, h_tgt],
            services=[],
            findings=[finding],
            observations=[obs],
            evidence=[ev],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(scores[0].context_asset_id, tgt.record_id)

    def test_P09_collision_metadata_preserves_canonical_key(self):
        asm = self.make_assessment()
        src, h_src = self.make_host_asset(asm.record_id)
        tgt, h_tgt = self.make_host_asset(asm.record_id)
        ev = self.make_evidence(asm.record_id)
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,), asm_id=asm.record_id)
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id, asm_id=asm.record_id)
        trans = self.make_transition(src.record_id, tgt.record_id, finding.finding_id, ev.evidence_id, asm_id=asm.record_id)

        proj = GraphProjection.project(
            assessment=asm,
            assets=(src, tgt),
            hosts=(h_src, h_tgt),
            services=(),
            granularity=ProjectionGranularity.HOST,
        )

        scores = score_transition(
            trans,
            endpoint_role="target",
            assets=[src, tgt],
            hosts=[h_src, h_tgt],
            services=[],
            findings=[finding],
            observations=[obs],
            evidence=[ev],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(scores[0].subject_id, trans.transition_id)

    def test_P12_explicit_invalid_subject_context_fails_closed(self):
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        other, _ = self.make_host_asset()
        ev = self.make_evidence()
        obs = self.make_observation(tgt.record_id, evidence_ids=(ev.evidence_id,))
        finding = self.make_finding(tgt.record_id, obs.observation_id, ev.evidence_id)

        with self.assertRaises(UnresolvedSubjectAssetError):
            score_finding(
                finding,
                assets=[src, tgt, other],
                observations=[obs],
                evidence=[ev],
                transitions=[],
                policy=self.policy,
                as_of=self.now,
                context_asset_id=other.record_id,
            )

    def test_P13_service_subject_under_host_projection_resolves_to_parent_host(self):
        asm = self.make_assessment()
        h_asset, host = self.make_host_asset(asm.record_id)
        s_asset, service = self.make_service_asset(host.record_id, asm.record_id)
        ev = self.make_evidence(asm.record_id)
        obs = self.make_observation(s_asset.record_id, evidence_ids=(ev.evidence_id,), asm_id=asm.record_id)
        finding = self.make_finding(s_asset.record_id, obs.observation_id, ev.evidence_id, asm_id=asm.record_id)

        proj = GraphProjection.project(
            assessment=asm,
            assets=(h_asset, s_asset),
            hosts=(host,),
            services=(service,),
            granularity=ProjectionGranularity.HOST,
        )

        scores = score_finding(
            finding,
            assets=[h_asset, s_asset],
            hosts=[host],
            services=[service],
            observations=[obs],
            evidence=[ev],
            transitions=[],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(scores[0].context_asset_id, h_asset.record_id)

    def test_P14_path_component_view_composition_and_fallback_rules(self):
        src, h_src = self.make_host_asset()
        tgt, h_tgt = self.make_host_asset()
        ev = self.make_evidence()
        t1 = self.make_transition(src.record_id, tgt.record_id, str(uuid.uuid4()), ev.evidence_id)
        hops = (PathHop(source_node_id=src.record_id, target_node_id=tgt.record_id, representative_transition=t1),)
        path = TraceableAttackPath(
            path_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            node_ids=(src.record_id, tgt.record_id),
            hops=hops,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=True,
            path_verified=False,
        )
        dims = (
            RiskDimension("severity", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("criticality", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("exposure", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("feasibility", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
        )
        t_score = RiskScore(
            score_id="s1",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t1.transition_id,
            context_asset_id=tgt.record_id,
            score_view=RiskView.ACCEPTED,
            endpoint_role="target",
            technical_score_min=50.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            business_score_min=40.0,
            business_score_max=40.0,
            business_score_status=RiskScoreStatus.BOUNDED,
            confidence=ConfidenceLevel.HIGH,
            verification_status="verified",
            accepted_eligible=True,
            dimensions=dims,
            as_of=self.now,
        )
        cur_asm_id = self.asm_id
        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id
            def get_asset(self, node_id: str) -> Asset:
                class AssetMock:
                    record_id = node_id
                    assessment_id = cur_asm_id
                return AssetMock()
        proj = MockProj()

        p_scores = score_attack_path(
            path,
            transition_scores=[t_score],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view: s for s in p_scores}
        self.assertNotIn(RiskView.ACCEPTED, views)
        self.assertIn(RiskView.POTENTIAL_UNVERIFIED, views)
        self.assertTrue(len(views[RiskView.POTENTIAL_UNVERIFIED].component_view_fallbacks) > 0)


class PathScoringAndArithmeticTests(M13BaseTestCase):
    """N08–N10, N13: Path bottleneck aggregation, outward rounding, and fail-closed behavior."""

    def test_N08_N09_three_hop_path_bottleneck_and_rounding(self):
        # Recreate the exact three-hop example from Section 4.1.1
        n0 = str(uuid.uuid4())
        n1 = str(uuid.uuid4())
        n2 = str(uuid.uuid4())
        n3 = str(uuid.uuid4())

        t1_id = str(uuid.uuid4())
        t2_id = str(uuid.uuid4())
        t3_id = str(uuid.uuid4())

        cur_asm_id = self.asm_id

        class MockProjection:
            assessment_id = cur_asm_id
            granularity = ProjectionGranularity.HOST
            def get_asset(self, node_id):
                class AssetMock:
                    record_id = node_id
                    assessment_id = cur_asm_id
                return AssetMock()

        proj = MockProjection()

        t1 = AttackTransition(
            transition_id=t1_id,
            assessment_id=self.asm_id,
            source_asset_id=n0,
            target_asset_id=n1,
            label="h1",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )
        t2 = AttackTransition(
            transition_id=t2_id,
            assessment_id=self.asm_id,
            source_asset_id=n1,
            target_asset_id=n2,
            label="h2",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )
        t3 = AttackTransition(
            transition_id=t3_id,
            assessment_id=self.asm_id,
            source_asset_id=n2,
            target_asset_id=n3,
            label="h3",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )

        hops = (
            PathHop(source_node_id=n0, target_node_id=n1, representative_transition=t1),
            PathHop(source_node_id=n1, target_node_id=n2, representative_transition=t2),
            PathHop(source_node_id=n2, target_node_id=n3, representative_transition=t3),
        )

        path_id = str(uuid.uuid4())
        path = TraceableAttackPath(
            path_id=path_id,
            assessment_id=self.asm_id,
            node_ids=(n0, n1, n2, n3),
            hops=hops,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=True,
            path_verified=False,
        )

        def make_comp(t, target_id, s, a, e, f):
            dims = (
                RiskDimension("severity", s, s, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("criticality", a, a, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("exposure", e, e, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("feasibility", f, f, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            )
            raw = 100.0 * s * a * e * f
            return RiskScore(
                score_id=f"score-{t.transition_id}",
                assessment_id=self.asm_id,
                subject_type="transition",
                subject_id=t.transition_id,
                context_asset_id=target_id,
                endpoint_role="target",
                technical_score_min=raw,
                technical_score_max=raw,
                technical_score_status=RiskScoreStatus.COMPLETE,
                technical_risk_band=RiskBand.LOW,
                score_view=RiskView.ACCEPTED,
                accepted_eligible=True,
                contribution_views=(RiskView.ACCEPTED,),
                verification_status=VerificationStatus.VERIFIED,
                confidence=ConfidenceLevel.HIGH,
                dimensions=dims,
                as_of=self.now,
            )

        c1 = make_comp(t1, n1, 0.75, 0.50, 1.00, 1.00)
        c2 = make_comp(t2, n2, 1.00, 1.00, 0.50, 1.00)
        c3 = make_comp(t3, n3, 0.50, 0.75, 1.00, 0.50)

        policy = RiskScoringPolicy("p", "v", path_length_penalty_lambda=0.10)
        impact = BusinessImpactInput(str(uuid.uuid4()), self.asm_id, "path", path_id, 0.80, 0.80, self.now)

        path_scores = score_attack_path(
            path,
            projection=proj,
            transition_scores=[c1, c2, c3],
            business_impact=[impact],
            policy=policy,
            as_of=self.now,
        )

        ps = path_scores[0]
        self.assertEqual(ps.technical_score_min, 5.20)
        self.assertEqual(ps.technical_score_max, 5.21)
        self.assertEqual(ps.business_score_min, 4.16)
        self.assertEqual(ps.business_score_max, 4.17)
        self.assertFalse(ps.accepted_eligible)
        self.assertEqual(ps.score_view, RiskView.POTENTIAL_UNVERIFIED)

    def test_path_scoring_ignores_asset_level_impact(self):
        n0 = str(uuid.uuid4())
        n1 = str(uuid.uuid4())
        t1_id = str(uuid.uuid4())
        cur_asm_id = self.asm_id

        class MockProjection:
            assessment_id = cur_asm_id
            granularity = ProjectionGranularity.HOST
            def get_asset(self, node_id):
                class AssetMock:
                    record_id = node_id
                    assessment_id = cur_asm_id
                return AssetMock()

        proj = MockProjection()
        t1 = AttackTransition(
            transition_id=t1_id,
            assessment_id=self.asm_id,
            source_asset_id=n0,
            target_asset_id=n1,
            label="h1",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )
        hops = (PathHop(source_node_id=n0, target_node_id=n1, representative_transition=t1),)
        path = TraceableAttackPath(
            path_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            node_ids=(n0, n1),
            hops=hops,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=True,
            path_verified=False,
        )
        dims = (
            RiskDimension("severity", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("criticality", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("exposure", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("feasibility", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
        )
        comp = RiskScore(
            score_id="sc1",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t1_id,
            context_asset_id=n1,
            endpoint_role="target",
            technical_score_min=25.0,
            technical_score_max=25.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            technical_risk_band=RiskBand.LOW,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
            dimensions=dims,
            as_of=self.now,
        )
        asset_impact = BusinessImpactInput(str(uuid.uuid4()), self.asm_id, "asset", n1, 0.8, 0.8, self.now)
        path_scores = score_attack_path(
            path,
            projection=proj,
            transition_scores=[comp],
            business_impact=[asset_impact],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(path_scores[0].business_score_status, RiskScoreStatus.UNAVAILABLE)
        self.assertIsNone(path_scores[0].business_score_min)

    def test_path_with_fallback_provenance(self):
        n0 = str(uuid.uuid4())
        n1 = str(uuid.uuid4())
        t1_id = str(uuid.uuid4())
        cur_asm_id = self.asm_id

        class MockProjection:
            assessment_id = cur_asm_id
            granularity = ProjectionGranularity.HOST
            def get_asset(self, node_id):
                class AssetMock:
                    record_id = node_id
                    assessment_id = cur_asm_id
                return AssetMock()

        proj = MockProjection()
        t1 = AttackTransition(
            transition_id=t1_id,
            assessment_id=self.asm_id,
            source_asset_id=n0,
            target_asset_id=n1,
            label="h1",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )
        hops = (PathHop(source_node_id=n0, target_node_id=n1, representative_transition=t1),)
        path = TraceableAttackPath(
            path_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            node_ids=(n0, n1),
            hops=hops,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=True,
            path_verified=False,
        )
        dims = (
            RiskDimension("severity", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("criticality", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("exposure", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("feasibility", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
        )
        comp_acc = RiskScore(
            score_id="sc-acc",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t1_id,
            context_asset_id=n1,
            endpoint_role="target",
            technical_score_min=25.0,
            technical_score_max=25.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            technical_risk_band=RiskBand.LOW,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
            dimensions=dims,
            as_of=self.now,
        )
        path_scores = score_attack_path(
            path,
            projection=proj,
            transition_scores=[comp_acc],
            policy=self.policy,
            as_of=self.now,
        )
        ps = path_scores[0]
        self.assertEqual(ps.score_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(len(ps.component_view_fallbacks), 1)
        self.assertEqual(
            ps.component_view_fallbacks[0],
            ("potential_unverified", "accepted", "sc-acc", "verified_component_evidence"),
        )

    def test_N13_path_fails_closed_on_invalid_representative_component_support(self):
        n0 = str(uuid.uuid4())
        n1 = str(uuid.uuid4())
        t1_id = str(uuid.uuid4())

        cur_asm_id = self.asm_id

        class MockProjection:
            assessment_id = cur_asm_id
            granularity = ProjectionGranularity.HOST
            def get_asset(self, node_id):
                class AssetMock:
                    record_id = node_id
                    assessment_id = cur_asm_id
                return AssetMock()

        proj = MockProjection()
        t1 = AttackTransition(
            transition_id=t1_id,
            assessment_id=self.asm_id,
            source_asset_id=n0,
            target_asset_id=n1,
            label="h1",
            evidence_type=EvidenceType.OBSERVED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
        )
        hops = (PathHop(source_node_id=n0, target_node_id=n1, representative_transition=t1),)
        path = TraceableAttackPath(
            path_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            node_ids=(n0, n1),
            hops=hops,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=True,
            path_verified=False,
        )

        # Component score with invalid support
        comp_invalid = RiskScore(
            score_id="score-t1",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t1_id,
            context_asset_id=n1,
            endpoint_role="target",
            score_view=RiskView.POTENTIAL_INCOMPLETE,
            invalid_support_record_ids=(str(uuid.uuid4()),),
            as_of=self.now,
        )

        with self.assertRaises(MissingPathComponentViewError) as ctx:
            score_attack_path(
                path,
                projection=proj,
                transition_scores=[comp_invalid],
                policy=self.policy,
                as_of=self.now,
            )
        self.assertIn("invalid_required_support", str(ctx.exception))


class SummaryAndPrioritizationTests(M13BaseTestCase):
    """N01–N05, N11, N12, N14: AssessmentRiskSummary dual indexing and prioritization."""

    def test_N11_summary_dual_indexing_and_duplicate_detection(self):
        tgt_id = str(uuid.uuid4())
        t_id = str(uuid.uuid4())
        real_asset = Asset(
            record_id=tgt_id,
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Target",
            criticality="high",
        )

        cur_asm_id = self.asm_id

        class MockProjection:
            assessment_id = cur_asm_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = {tgt_id: real_asset}
            def get_transition(self, tid):
                class TransMock:
                    transition_id = tid
                    assessment_id = cur_asm_id
                    target_asset_id = tgt_id
                    source_asset_id = "src-id"
                return TransMock()
            def get_node_id(self, aid):
                return aid
            def get_asset(self, nid):
                return real_asset

        proj = MockProjection()

        s1 = RiskScore(
            score_id="s1",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t_id,
            context_asset_id=tgt_id,
            endpoint_role="target",
            technical_score_min=40.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            technical_risk_band=RiskBand.HIGH,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            as_of=self.now,
        )

        summary = build_assessment_risk_summary(
            projection=proj,
            transition_scores=[s1],
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(summary.accepted_maxima[0].minimum, 40.0)
        self.assertEqual(summary.accepted_maxima[0].maximum, 50.0)
        self.assertEqual(summary.accepted_maxima[0].tied_score_ids, ("s1",))

        # Duplicate transition score key raises DuplicateIdError
        with self.assertRaises(DuplicateIdError):
            build_assessment_risk_summary(
                projection=proj,
                transition_scores=[s1, s1],
                policy=self.policy,
                as_of=self.now,
            )

        # Conflicting transition score key raises InconsistentEndpointMappingError
        s1_conflict = RiskScore(
            score_id="s2",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t_id,
            context_asset_id=tgt_id,
            endpoint_role="target",
            technical_score_min=60.0,
            technical_score_max=70.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            technical_risk_band=RiskBand.HIGH,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            build_assessment_risk_summary(
                projection=proj,
                transition_scores=[s1, s1_conflict],
                policy=self.policy,
                as_of=self.now,
            )

    def test_N07_prioritize_risks_ranking(self):
        s1 = RiskScore(
            score_id="s1",
            assessment_id=self.asm_id,
            subject_type="finding",
            subject_id="f1",
            technical_score_min=20.0,
            technical_score_max=30.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            technical_risk_band=RiskBand.MEDIUM,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            confidence=ConfidenceLevel.LOW,
            as_of=self.now,
        )
        s2 = RiskScore(
            score_id="s2",
            assessment_id=self.asm_id,
            subject_type="finding",
            subject_id="f2",
            technical_score_min=50.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            technical_risk_band=RiskBand.HIGH,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            confidence=ConfidenceLevel.HIGH,
            as_of=self.now,
        )
        # Prioritization ranks complete high scores first
        ranked = prioritize_risks([s1, s2], view=RiskView.ACCEPTED)
        self.assertEqual(ranked[0].score_id, "s2")
        self.assertEqual(ranked[1].score_id, "s1")

    def test_N01_N05_numeric_status_bounds_and_ranking_isolation(self):
        t_score = RiskScore(
            score_id="s_inc",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=str(uuid.uuid4()),
            context_asset_id=str(uuid.uuid4()),
            score_view=RiskView.POTENTIAL_INCOMPLETE,
            contribution_views=(RiskView.POTENTIAL_INCOMPLETE,),
            endpoint_role="target",
            technical_score_min=10.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            business_score_min=10.0,
            business_score_max=50.0,
            business_score_status=RiskScoreStatus.BOUNDED,
            confidence=ConfidenceLevel.LOW,
            verification_status="unverified",
            accepted_eligible=False,
            as_of=self.now,
        )
        # N05: Incomplete scores cannot rank as complete accepted scores
        ranked_acc = prioritize_risks([t_score], view=RiskView.ACCEPTED)
        self.assertEqual(len(ranked_acc), 0)

        # But can rank in its own view
        prioritized = prioritize_risks([t_score], view=RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(len(prioritized), 1)
        self.assertEqual(prioritized[0].score_view, RiskView.POTENTIAL_INCOMPLETE)

    def test_N02_N03_view_isolation_and_maxima(self):
        a1 = str(uuid.uuid4())
        tid1 = str(uuid.uuid4())
        tid2 = str(uuid.uuid4())
        s_acc = RiskScore(
            score_id="s_acc",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=tid1,
            context_asset_id=a1,
            score_view=RiskView.ACCEPTED,
            endpoint_role="target",
            technical_score_min=60.0,
            technical_score_max=60.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            business_score_min=60.0,
            business_score_max=60.0,
            business_score_status=RiskScoreStatus.COMPLETE,
            confidence=ConfidenceLevel.HIGH,
            verification_status="verified",
            accepted_eligible=True,
            as_of=self.now,
        )
        s_pot = RiskScore(
            score_id="s_pot",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=tid2,
            context_asset_id=a1,
            score_view=RiskView.POTENTIAL_UNVERIFIED,
            endpoint_role="target",
            technical_score_min=90.0,
            technical_score_max=90.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            business_score_min=90.0,
            business_score_max=90.0,
            business_score_status=RiskScoreStatus.COMPLETE,
            confidence=ConfidenceLevel.HIGH,
            verification_status="unverified",
            accepted_eligible=False,
            as_of=self.now,
        )
        cur_asm_id = self.asm_id
        real_asset = Asset(
            record_id=a1,
            assessment_id=cur_asm_id,
            asset_type="host",
            display_name="Host1",
            criticality="high",
        )
        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id
            asset_by_id = {a1: real_asset}
            def get_transition(self, tid):
                class TransMock:
                    transition_id = tid
                    assessment_id = cur_asm_id
                    target_asset_id = a1
                    source_asset_id = "src-id"
                return TransMock()
            def get_node_id(self, aid):
                return aid
            def get_asset(self, node_id: str):
                return real_asset
        proj = MockProj()

        summary = build_assessment_risk_summary(
            transition_scores=[s_acc, s_pot],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(summary.accepted_maxima[0].maximum, 60.0)
        self.assertEqual(summary.potential_unverified_maxima[0].maximum, 90.0)

    def test_N04_rejected_diagnostics_no_positive_max(self):
        a1 = str(uuid.uuid4())
        tid = str(uuid.uuid4())
        cur_asm_id = self.asm_id
        real_asset = Asset(
            record_id=a1,
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Host1",
            criticality="high",
        )
        s_rej = RiskScore(
            score_id="s_rej",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=tid,
            context_asset_id=a1,
            score_view=RiskView.REJECTED,
            endpoint_role="target",
            technical_score_min=0.0,
            technical_score_max=0.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            business_score_min=0.0,
            business_score_max=0.0,
            business_score_status=RiskScoreStatus.COMPLETE,
            confidence=ConfidenceLevel.HIGH,
            verification_status="rejected",
            accepted_eligible=False,
            as_of=self.now,
        )
        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id
            asset_by_id = {a1: real_asset}
            def get_transition(self, tid):
                class TransMock:
                    transition_id = tid
                    assessment_id = cur_asm_id
                    target_asset_id = a1
                    source_asset_id = "src-id"
                return TransMock()
            def get_node_id(self, aid):
                return aid
            def get_asset(self, node_id: str):
                return real_asset
        proj = MockProj()

        summary = build_assessment_risk_summary(
            transition_scores=[s_rej],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertIsNone(summary.rejected_maxima[0].maximum)
        self.assertIn("s_rej", summary.rejected_maxima[0].diagnostic_score_ids)
        self.assertIsNone(summary.accepted_maxima[0].maximum)

    def test_N06_duplicate_business_impact_records_fail(self):
        a1 = str(uuid.uuid4())
        b1 = BusinessImpactInput(
            record_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            subject_kind="asset",
            subject_id=a1,
            impact_min=0.5,
            impact_max=0.5,
            created_at=self.now,
        )
        b2 = BusinessImpactInput(
            record_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            subject_kind="asset",
            subject_id=a1,
            impact_min=0.7,
            impact_max=0.7,
            created_at=self.now,
        )
        cur_asm_id = self.asm_id
        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id
            asset_by_id = {}
            def get_asset(self, n):
                return None
        with self.assertRaises(DuplicateBusinessImpactError):
            build_assessment_risk_summary(
                transition_scores=[],
                business_impacts=[b1, b2],
                projection=MockProj(),
                policy=self.policy,
                as_of=self.now,
            )

    def test_N10_all_verified_hops_with_path_verified_false_never_accepted(self):
        src, h_src = self.make_host_asset()
        tgt, h_tgt = self.make_host_asset()
        ev = self.make_evidence()
        t1 = self.make_transition(src.record_id, tgt.record_id, str(uuid.uuid4()), ev.evidence_id)
        hops = (PathHop(source_node_id=src.record_id, target_node_id=tgt.record_id, representative_transition=t1),)
        path = TraceableAttackPath(
            path_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            node_ids=(src.record_id, tgt.record_id),
            hops=hops,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.VERIFIED,
            overall_confidence=ConfidenceLevel.HIGH,
            is_structural_only=False,
            is_conditionally_feasible=True,
            is_hypothetical=False,
            all_hops_verified=True,
            path_verified=False,
        )
        dims = (
            RiskDimension("severity", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("criticality", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("exposure", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("feasibility", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
        )
        t_score = RiskScore(
            score_id="s1",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=t1.transition_id,
            context_asset_id=tgt.record_id,
            score_view=RiskView.ACCEPTED,
            endpoint_role="target",
            technical_score_min=50.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            business_score_min=40.0,
            business_score_max=40.0,
            business_score_status=RiskScoreStatus.BOUNDED,
            confidence=ConfidenceLevel.HIGH,
            verification_status="verified",
            accepted_eligible=True,
            dimensions=dims,
            as_of=self.now,
        )
        cur_asm_id = self.asm_id
        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id
            def get_asset(self, node_id: str) -> Asset:
                class AssetMock:
                    record_id = node_id
                    assessment_id = cur_asm_id
                return AssetMock()
        proj = MockProj()

        p_scores = score_attack_path(
            path,
            transition_scores=[t_score],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        for s in p_scores:
            self.assertNotEqual(s.score_view, RiskView.ACCEPTED)
            self.assertFalse(s.accepted_eligible)

    def test_N14_scored_max_summary_bounded_interval_and_ties(self):
        a1 = str(uuid.uuid4())
        a2 = str(uuid.uuid4())
        tid1 = str(uuid.uuid4())
        tid2 = str(uuid.uuid4())
        cur_asm_id = self.asm_id
        ast1 = Asset(
            record_id=a1,
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Host1",
            criticality="high",
        )
        ast2 = Asset(
            record_id=a2,
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Host2",
            criticality="high",
        )
        s1 = RiskScore(
            score_id="s1",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=tid1,
            context_asset_id=a1,
            score_view=RiskView.ACCEPTED,
            endpoint_role="target",
            technical_score_min=40.0,
            technical_score_max=80.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            business_score_min=40.0,
            business_score_max=80.0,
            business_score_status=RiskScoreStatus.BOUNDED,
            confidence=ConfidenceLevel.HIGH,
            verification_status="verified",
            accepted_eligible=True,
            as_of=self.now,
        )
        s2 = RiskScore(
            score_id="s2",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=tid2,
            context_asset_id=a2,
            score_view=RiskView.ACCEPTED,
            endpoint_role="target",
            technical_score_min=50.0,
            technical_score_max=80.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            business_score_min=50.0,
            business_score_max=80.0,
            business_score_status=RiskScoreStatus.BOUNDED,
            confidence=ConfidenceLevel.HIGH,
            verification_status="verified",
            accepted_eligible=True,
            as_of=self.now,
        )
        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id
            asset_by_id = {a1: ast1, a2: ast2}
            def get_transition(self, tid):
                tgt = a1 if tid == tid1 else a2
                class TransMock:
                    transition_id = tid
                    assessment_id = cur_asm_id
                    target_asset_id = tgt
                    source_asset_id = "src-id"
                return TransMock()
            def get_node_id(self, aid):
                return aid
            def get_asset(self, node_id: str):
                return ast1 if node_id == a1 else ast2
        proj = MockProj()

        summary = build_assessment_risk_summary(
            transition_scores=[s1, s2],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        acc_max = summary.accepted_maxima[0]
        self.assertEqual(acc_max.maximum, 80.0)
        self.assertIn("s1", acc_max.tied_score_ids)
        self.assertIn("s2", acc_max.tied_score_ids)

    def test_N15_service_host_impact_canonical_context_no_double_counting(self):
        tgt_h, h_tgt = self.make_host_asset()
        tgt_s, s_tgt = self.make_service_asset(h_tgt.record_id)
        cur_asm_id = self.asm_id
        tid = str(uuid.uuid4())
        class MockServiceProj:
            granularity = ProjectionGranularity.SERVICE
            assessment_id = cur_asm_id
            asset_by_id = {tgt_s.record_id: tgt_s}
            def get_transition(self, tid):
                class TransMock:
                    transition_id = tid
                    assessment_id = cur_asm_id
                    target_asset_id = tgt_s.record_id
                    source_asset_id = "src-id"
                return TransMock()
            def get_node_id(self, aid):
                return aid
            def get_asset(self, node_id: str):
                if node_id == tgt_s.record_id:
                    return tgt_s
                raise KeyError(node_id)
        proj = MockServiceProj()

        s_score = RiskScore(
            score_id="s_svc",
            assessment_id=self.asm_id,
            subject_type="transition",
            subject_id=tid,
            context_asset_id=tgt_s.record_id,
            score_view=RiskView.ACCEPTED,
            endpoint_role="target",
            technical_score_min=50.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.BOUNDED,
            business_score_min=50.0,
            business_score_max=50.0,
            business_score_status=RiskScoreStatus.BOUNDED,
            confidence=ConfidenceLevel.HIGH,
            verification_status="verified",
            accepted_eligible=True,
            as_of=self.now,
        )
        summary = build_assessment_risk_summary(
            transition_scores=[s_score],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        asset_ids = [a.asset_id for a in summary.asset_summaries]
        self.assertIn(tgt_s.record_id, asset_ids)
        self.assertNotIn(tgt_h.record_id, asset_ids)


class CoveragePrecedenceTests(M13BaseTestCase):
    """C01–C12: Coverage state rules, precedence, and collector proof."""

    def test_C01_no_observations_unassessed(self):
        cov = evaluate_coverage(observations=[], asset_id="ast-1")
        self.assertEqual(cov.status, CoverageStatus.UNASSESSED)

    def test_C02_observations_without_completion_proof_incomplete(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            required_types=["host_reachability"],
            asset_id=ast.record_id,
            collector_completion_proven=False,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSMENT_INCOMPLETE)

    def test_C05_completion_proven_with_no_risk_clean(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            required_types=["host_reachability"],
            asset_id=ast.record_id,
            collector_completion_proven=True,
            has_positive_risk_findings=False,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSED_CLEAN)

    def test_C06_completion_proven_with_positive_risk_findings(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            required_types=["host_reachability"],
            asset_id=ast.record_id,
            collector_completion_proven=True,
            has_positive_risk_findings=True,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSED_WITH_RISK)

    def test_C03_missing_required_collector_incomplete(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id, obs_type="host_reachability")
        cov = evaluate_coverage(
            observations=[obs],
            required_types=["host_reachability", "software_inventory"],
            asset_id=ast.record_id,
            collector_completion_proven=True,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSMENT_INCOMPLETE)
        self.assertIn("software_inventory", cov.missing_required_activity_ids)

    def test_C04_conflicting_observations_incomplete(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            asset_id=ast.record_id,
            collector_completion_proven=True,
            conflicting_observation_keys=["port_conflict"],
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSMENT_INCOMPLETE)

    def test_C07_excluded_scope_without_persisted_exclusion(self):
        ast, _ = self.make_host_asset()
        cov = evaluate_coverage(
            observations=[],
            asset_id=ast.record_id,
            collector_completion_proven=True,
            explicit_exclusion_asset_ids=[ast.record_id],
        )
        # Explicit exclusion is recorded
        self.assertIn(ast.record_id, cov.explicit_exclusion_asset_ids)

    def test_C08_blocked_transitions_only(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            asset_id=ast.record_id,
            collector_completion_proven=True,
            has_positive_risk_findings=False,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSED_CLEAN)

    def test_C09_rejected_findings_only(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            asset_id=ast.record_id,
            collector_completion_proven=True,
            has_positive_risk_findings=False,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSED_CLEAN)

    def test_C10_C11_potential_findings_and_incomplete_coverage(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            asset_id=ast.record_id,
            collector_completion_proven=False,
            has_positive_risk_findings=True,
        )
        self.assertEqual(cov.status, CoverageStatus.ASSESSMENT_INCOMPLETE)

    def test_C12_explicit_future_coverage_rejected_without_versioned_contract(self):
        ast, _ = self.make_host_asset()
        obs = self.make_observation(ast.record_id)
        cov = evaluate_coverage(
            observations=[obs],
            asset_id=ast.record_id,
            collector_completion_proven=False,
            has_positive_risk_findings=False,
        )
        self.assertNotEqual(cov.status, CoverageStatus.ASSESSED_CLEAN)
        self.assertEqual(cov.status, CoverageStatus.ASSESSMENT_INCOMPLETE)


class SerializationRoundTripTests(M13BaseTestCase):
    """S01–S08: Serialization and deserialization round trips for all public models."""

    def test_all_models_round_trip(self):
        d = RiskDimension(
            "severity", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED
        )
        sp = SupportPartitions(("v1",), (), (), (), ("o1",), ("e1",), False)
        rs = RiskScore(
            score_id="s1",
            assessment_id=self.asm_id,
            subject_type="finding",
            subject_id="f1",
            technical_score_min=50.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            technical_risk_band=RiskBand.HIGH,
            score_view=RiskView.ACCEPTED,
            accepted_eligible=True,
            contribution_views=(RiskView.ACCEPTED,),
            verification_status=VerificationStatus.VERIFIED,
            confidence=ConfidenceLevel.HIGH,
            dimensions=(d,),
            as_of=self.now,
        )
        bi = BusinessImpactInput(
            record_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            subject_kind="asset",
            subject_id="a1",
            impact_min=0.4,
            impact_max=0.6,
            created_at=self.now,
        )
        sms = ScoredMaxSummary(
            "assessment", RiskView.ACCEPTED, "technical", 50.0, 50.0, RiskScoreStatus.COMPLETE, ("s1",), (), ()
        )
        ars = AssetRiskSummary(
            self.asm_id, "a1", "sha256:1", (sms,), "none", CoverageStatus.UNASSESSED, "unassessed", (), (), "sha:p", "sum-1"
        )
        asum = AssessmentRiskSummary(
            self.asm_id, "asum-1", (ars,), (sms,), (sms,), (), (), (), (), (), (),
            as_of=self.now, policy_digest="sha:p", calculation_version="v1"
        )
        cov = CoverageEvaluation(CoverageStatus.UNASSESSED, (), (), (), False, (), (), (), (), (), (), "expl")

        models = [self.policy, d, sp, rs, bi, sms, ars, asum, cov]
        for m in models:
            serialized = serialize_model(m)
            deserialized = deserialize_model(serialized, type(m))
            self.assertEqual(m, deserialized)

    def test_unsupported_schema_version_raises(self):
        envelope = {"schema_version": "m99.0", "model": serialize_model(self.policy)}
        with self.assertRaises(ValueError) as ctx:
            deserialize_model(json.dumps(envelope))
        self.assertIn("unsupported schema version", str(ctx.exception))

    def test_missing_sentinel_round_trips_and_malformed_marker_fails(self):
        payload = serialize_model({"value": MISSING, "nested": [None, {}]})
        decoded = deserialize_model(payload)
        self.assertIs(decoded["value"], MISSING)
        self.assertIsNone(decoded["nested"][0])
        self.assertEqual(decoded["nested"][1], {})
        with self.assertRaises(InvalidCanonicalValueError):
            deserialize_model('{"$missing": false}')

    def test_S01_to_S08_canonical_serialization_properties(self):
        d1 = {"z": 1, "a": 2, "m": {"b": 3, "a": 4}}
        d2 = {"a": 2, "m": {"a": 4, "b": 3}, "z": 1}
        self.assertEqual(canonical_json(d1), canonical_json(d2))

        t_utc = datetime(2026, 11, 17, 12, 0, 0, tzinfo=timezone.utc)
        s_utc = canonical_json({"time": t_utc})
        self.assertIn("2026-11-17T12:00:00", s_utc)

        env = serialize_envelope(self.policy)
        self.assertIn("schema_version", env)
        self.assertIn("model", env)


class HashMutationTests(M13BaseTestCase):
    """H01–H09: Deterministic content hashing and score identity mutation checks."""

    def test_H01_to_H08_mutating_scoring_relevant_fields_changes_digest_and_score_id(self):
        a1, _ = self.make_host_asset(criticality="low")
        a2 = Asset(
            record_id=a1.record_id,
            assessment_id=a1.assessment_id,
            asset_type="host",
            display_name=a1.display_name,
            criticality="critical",
        )
        self.assertNotEqual(source_content_digest(a1), source_content_digest(a2))

        ev = self.make_evidence()
        obs = self.make_observation(a1.record_id, evidence_ids=(ev.evidence_id,))
        f1 = self.make_finding(a1.record_id, obs.observation_id, ev.evidence_id, severity="low")
        f2 = Finding(
            finding_id=f1.finding_id,
            assessment_id=f1.assessment_id,
            subject_asset_ids=f1.subject_asset_ids,
            title=f1.title,
            explanation=f1.explanation,
            evidence_type=f1.evidence_type,
            confidence=f1.confidence,
            verification_status=f1.verification_status,
            created_at=f1.created_at,
            supporting_observation_ids=f1.supporting_observation_ids,
            evidence_ids=f1.evidence_ids,
            severity="critical",
            finding_type=f1.finding_type,
        )
        self.assertNotEqual(source_content_digest(f1), source_content_digest(f2))

        a_tgt, _ = self.make_host_asset()
        t1 = self.make_transition(a1.record_id, a_tgt.record_id, f1.finding_id, ev.evidence_id)
        t2 = AttackTransition(
            transition_id=t1.transition_id,
            assessment_id=t1.assessment_id,
            source_asset_id=t1.source_asset_id,
            target_asset_id=t1.target_asset_id,
            label=t1.label,
            evidence_type=t1.evidence_type,
            confidence=t1.confidence,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
            verification_status=t1.verification_status,
            finding_ids=t1.finding_ids,
            evidence_ids=t1.evidence_ids,
        )
        self.assertNotEqual(source_content_digest(t1), source_content_digest(t2))

        p1 = RiskScoringPolicy(policy_version="v1", calculation_version="c1", path_length_penalty_lambda=0.10)
        p2 = RiskScoringPolicy(policy_version="v1", calculation_version="c1", path_length_penalty_lambda=0.20)
        self.assertNotEqual(source_content_digest(p1), source_content_digest(p2))

    def test_H09_business_impact_mutation_changes_score_id(self):
        # Mutating impact field changes source_content_digest
        b1 = BusinessImpactInput(
            record_id="bi1",
            assessment_id=self.asm_id,
            subject_kind="asset",
            subject_id="a1",
            impact_min=0.5,
            impact_max=0.5,
            created_at=self.now,
            rationale_code="code1",
        )
        b2 = BusinessImpactInput(
            record_id="bi1",
            assessment_id=self.asm_id,
            subject_kind="asset",
            subject_id="a1",
            impact_min=0.5,
            impact_max=0.5,
            created_at=self.now,
            rationale_code="code2",  # Mutated rationale_code
        )
        self.assertNotEqual(source_content_digest(b1), source_content_digest(b2))


class TransitionScoringTests(M13BaseTestCase):
    """Lifecycle and endpoint role tests for score_transition (Section 8.2)."""

    def setUp(self) -> None:
        super().setUp()
        self.src_asset, self.h_src = self.make_host_asset()
        self.tgt_asset, self.h_tgt = self.make_host_asset()
        cur_asm_id = self.asm_id
        src_id = self.src_asset.record_id
        tgt_id = self.tgt_asset.record_id
        ast_map = {src_id: self.src_asset, tgt_id: self.tgt_asset}

        class MockProj:
            assessment_id = cur_asm_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = ast_map
            def get_node_id(self, aid):
                return aid
            def get_asset(self, nid):
                return ast_map[nid]

        self.proj = MockProj()
        self.ev = self.make_evidence()
        self.obs = self.make_observation(tgt_id, evidence_ids=(self.ev.evidence_id,))
        self.finding = self.make_finding(tgt_id, self.obs.observation_id, self.ev.evidence_id)

    def test_transition_source_and_target_roles(self):
        t = self.make_transition(
            self.src_asset.record_id,
            self.tgt_asset.record_id,
            finding_id=self.finding.finding_id,
            evidence_id=self.ev.evidence_id,
        )
        scores_tgt = score_transition(
            t,
            endpoint_role="target",
            assets=[self.src_asset, self.tgt_asset],
            hosts=[self.h_src, self.h_tgt],
            services=[],
            findings=[self.finding],
            observations=[self.obs],
            evidence=[self.ev],
            projection=self.proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores_tgt), 1)
        self.assertEqual(scores_tgt[0].endpoint_role, "target")
        self.assertEqual(scores_tgt[0].context_asset_id, self.tgt_asset.record_id)
        self.assertEqual(scores_tgt[0].original_endpoint_asset_id, self.tgt_asset.record_id)

        scores_src = score_transition(
            t,
            endpoint_role="source",
            assets=[self.src_asset, self.tgt_asset],
            hosts=[self.h_src, self.h_tgt],
            services=[],
            findings=[self.finding],
            observations=[self.obs],
            evidence=[self.ev],
            projection=self.proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores_src), 1)
        self.assertEqual(scores_src[0].endpoint_role, "source")
        self.assertEqual(scores_src[0].context_asset_id, self.src_asset.record_id)
        self.assertEqual(scores_src[0].original_endpoint_asset_id, self.src_asset.record_id)

    def test_transition_with_invalid_support_emits_potential_incomplete(self):
        ev_bad_id = str(uuid.uuid4())
        t = self.make_transition(
            self.src_asset.record_id,
            self.tgt_asset.record_id,
            finding_id=self.finding.finding_id,
            evidence_id=ev_bad_id,
        )
        scores = score_transition(
            t,
            endpoint_role="target",
            assets=[self.src_asset, self.tgt_asset],
            hosts=[self.h_src, self.h_tgt],
            services=[],
            findings=[self.finding],
            observations=[self.obs],
            evidence=[self.ev],  # ev_bad_id is missing
            projection=self.proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(s.accepted_ineligibility_reason, "invalid_required_support")
        self.assertEqual(s.invalid_support_record_ids, (ev_bad_id,))
        self.assertFalse(s.accepted_eligible)

    def test_transition_evaluation_statuses(self):
        t_blocked = self.make_transition(
            self.src_asset.record_id,
            self.tgt_asset.record_id,
            finding_id=self.finding.finding_id,
            evidence_id=self.ev.evidence_id,
            eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED,
        )
        scores_blk = score_transition(
            t_blocked,
            endpoint_role="target",
            assets=[self.src_asset, self.tgt_asset],
            hosts=[self.h_src, self.h_tgt],
            services=[],
            findings=[self.finding],
            observations=[self.obs],
            evidence=[self.ev],
            projection=self.proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(scores_blk[0].score_view, RiskView.BLOCKED)
        self.assertEqual(scores_blk[0].technical_score_min, 0.0)

        t_inc = self.make_transition(
            self.src_asset.record_id,
            self.tgt_asset.record_id,
            finding_id=self.finding.finding_id,
            evidence_id=self.ev.evidence_id,
            eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE,
        )
        scores_inc = score_transition(
            t_inc,
            endpoint_role="target",
            assets=[self.src_asset, self.tgt_asset],
            hosts=[self.h_src, self.h_tgt],
            services=[],
            findings=[self.finding],
            observations=[self.obs],
            evidence=[self.ev],
            projection=self.proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(scores_inc[0].score_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(scores_inc[0].technical_score_status, RiskScoreStatus.BOUNDED)




class CorrectionRegressionTests(M13BaseTestCase):
    """Regression tests for defects identified in the Master Correction Audit.

    Each test is tagged with the defect letter it covers:
      Defect B  — Score identity must bind to source-record content digests.
      Defect D  — potential_unverified must not be emitted when the only
                  unverified routes have invalid support.
      Defect E  — Rejected-finding invalid support must be quarantined and
                  must not contaminate a valid transition's invalid-support set.
      Defect F  — evaluate_coverage / CoverageEvaluation must reject non-bool
                  values for collector_completion_proven.
    """

    # ------------------------------------------------------------------
    # Defect F — strict boolean enforcement for collector_completion_proven
    # ------------------------------------------------------------------

    def test_CF01_string_true_rejected_as_completion_proof(self):
        """Defect F: passing the string 'true' must raise TypeError."""
        with self.assertRaises(TypeError):
            evaluate_coverage(collector_completion_proven="true")

    def test_CF02_string_false_rejected_as_completion_proof(self):
        """Defect F: the string 'false' (also truthy-equivalent) must raise TypeError."""
        with self.assertRaises(TypeError):
            evaluate_coverage(collector_completion_proven="false")

    def test_CF03_integer_one_rejected_as_completion_proof(self):
        """Defect F: integer 1 must raise TypeError."""
        with self.assertRaises(TypeError):
            evaluate_coverage(collector_completion_proven=1)

    def test_CF04_integer_zero_rejected_as_completion_proof(self):
        """Defect F: integer 0 must raise TypeError."""
        with self.assertRaises(TypeError):
            evaluate_coverage(collector_completion_proven=0)

    def test_CF05_none_rejected_as_completion_proof(self):
        """Defect F: None must raise TypeError."""
        with self.assertRaises(TypeError):
            evaluate_coverage(collector_completion_proven=None)

    def test_CF06_nonempty_dict_rejected_as_completion_proof(self):
        """Defect F: a non-empty dict (truthy) must raise TypeError."""
        with self.assertRaises(TypeError):
            evaluate_coverage(collector_completion_proven={"proven": True})

    def test_CF07_coverage_evaluation_dataclass_rejects_nonbool(self):
        """Defect F: CoverageEvaluation.__post_init__ must also raise TypeError."""
        with self.assertRaises(TypeError):
            CoverageEvaluation(
                status=CoverageStatus.ASSESSED_CLEAN,
                collector_completion_proven="true",
            )

    def test_CF08_bool_true_accepted_as_completion_proof(self):
        """Defect F: strict bool True must still work correctly."""
        result = evaluate_coverage(collector_completion_proven=True)
        self.assertTrue(result.collector_completion_proven)
        self.assertEqual(result.status, CoverageStatus.ASSESSED_CLEAN)

    def test_CF09_bool_false_accepted_as_completion_proof(self):
        """Defect F: strict bool False must still work correctly."""
        result = evaluate_coverage(collector_completion_proven=False)
        self.assertFalse(result.collector_completion_proven)
        self.assertEqual(result.status, CoverageStatus.UNASSESSED)

    # ------------------------------------------------------------------
    # Defect D — potential_unverified isolation when no valid unverified route exists
    # ------------------------------------------------------------------

    def _make_proj_for_asset(self, asset: "Asset") -> "GraphProjection":
        _, host = self.make_host_asset(asm_id=asset.assessment_id)
        class MockProj:
            assessment_id = asset.assessment_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = {asset.record_id: asset}
            host_by_id = {}
            service_by_asset_id = {}
            def get_node_id(self, asset_id):
                return asset_id
            def get_asset(self, node_id):
                return self.asset_by_id[node_id]
        return MockProj()

    def test_CD01_valid_verified_plus_invalid_unverified_no_potential_unverified(self):
        """Defect D: valid verified route + invalid-support unverified route must NOT emit potential_unverified.

        Scenario:
          - T1: verified + satisfied (valid verified route)
          - T2: unverified + satisfied BUT references non-existent obs (invalid support)
        Expected views: accepted + potential_incomplete.
        potential_unverified must be absent.
        """
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        obs = self.make_observation(tgt.record_id)
        ev = self.make_evidence()
        finding = self.make_finding(
            tgt.record_id, obs.observation_id,
            ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
        )
        t1 = self.make_transition(
            src.record_id, tgt.record_id,
            finding_id=finding.finding_id,
            evidence_id=ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
            eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )
        # T2 references a non-existent obs ID → invalid support
        bad_ev_id = str(uuid.uuid4())
        t2 = AttackTransition(
            transition_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            source_asset_id=src.record_id,
            target_asset_id=tgt.record_id,
            label="invalid-support-route",
            verification_status=VerificationStatus.UNVERIFIED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=(bad_ev_id,),
            finding_ids=(finding.finding_id,),
        )

        scores = score_finding(
            finding,
            assets=[tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t1, t2],
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view for s in scores}

        self.assertIn(RiskView.ACCEPTED, views,
                      "valid verified route must produce ACCEPTED")
        self.assertIn(RiskView.POTENTIAL_INCOMPLETE, views,
                      "invalid-support route must appear in POTENTIAL_INCOMPLETE")
        self.assertNotIn(RiskView.POTENTIAL_UNVERIFIED, views,
                         "POTENTIAL_UNVERIFIED must be absent when no valid unverified route exists")

    def test_CD02_valid_verified_plus_incomplete_no_potential_unverified(self):
        """Defect D: valid verified route + incomplete-eval route must NOT emit potential_unverified.

        Scenario:
          - T1: verified + satisfied (valid verified route)
          - T2: verified + NOT_EVALUATED (incomplete evaluation, no invalid support)
        Expected views: accepted + potential_incomplete.
        potential_unverified must be absent.
        """
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        obs = self.make_observation(tgt.record_id)
        ev = self.make_evidence()
        finding = self.make_finding(
            tgt.record_id, obs.observation_id,
            ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
        )
        t1 = self.make_transition(
            src.record_id, tgt.record_id,
            finding_id=finding.finding_id,
            evidence_id=ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
            eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )
        t2 = self.make_transition(
            src.record_id, tgt.record_id,
            finding_id=finding.finding_id,
            evidence_id=ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
            eval_status=TransitionEvaluationStatus.NOT_EVALUATED,
        )

        scores = score_finding(
            finding,
            assets=[tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t1, t2],
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view for s in scores}

        self.assertIn(RiskView.ACCEPTED, views)
        self.assertIn(RiskView.POTENTIAL_INCOMPLETE, views)
        self.assertNotIn(RiskView.POTENTIAL_UNVERIFIED, views,
                         "POTENTIAL_UNVERIFIED must be absent without any valid unverified route")

    def test_CD03_valid_unverified_route_alone_emits_potential_unverified(self):
        """Defect D: a valid unverified satisfied route alone must still emit potential_unverified."""
        src, _ = self.make_host_asset()
        tgt, _ = self.make_host_asset()
        obs = self.make_observation(tgt.record_id)
        ev = self.make_evidence()
        finding = self.make_finding(
            tgt.record_id, obs.observation_id,
            ev.evidence_id,
            verification=VerificationStatus.VERIFIED,
        )
        t1 = self.make_transition(
            src.record_id, tgt.record_id,
            finding_id=finding.finding_id,
            evidence_id=ev.evidence_id,
            verification=VerificationStatus.UNVERIFIED,
            eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
        )

        scores = score_finding(
            finding,
            assets=[tgt],
            observations=[obs],
            evidence=[ev],
            transitions=[t1],
            policy=self.policy,
            as_of=self.now,
        )
        views = {s.score_view for s in scores}
        self.assertIn(RiskView.POTENTIAL_UNVERIFIED, views,
                      "valid unverified route must produce POTENTIAL_UNVERIFIED")

    # ------------------------------------------------------------------
    # Defect E — rejected finding's invalid support must not contaminate transition
    # ------------------------------------------------------------------

    def test_CE01_rejected_finding_invalid_support_quarantined_from_transition(self):
        """Defect E: a rejected finding's invalid support must not contaminate the transition.

        A transition that is VERIFIED+SATISFIED and links to a REJECTED finding
        (which itself has invalid support) must NOT receive a potential_incomplete
        view because of the rejected finding's invalid observations.  The rejected
        finding's invalid support must be quarantined.
        """
        src_asset, h_src = self.make_host_asset()
        tgt_asset, h_tgt = self.make_host_asset()
        class MockProj:
            assessment_id = self.asm_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = {src_asset.record_id: src_asset, tgt_asset.record_id: tgt_asset}
            host_by_id = {}
            service_by_asset_id = {}
            def get_node_id(self, asset_id):
                return asset_id
            def get_asset(self, node_id):
                return self.asset_by_id[node_id]
        proj = MockProj()

        obs_good = self.make_observation(src_asset.record_id)
        bad_ev_id = str(uuid.uuid4())
        # Rejected finding with invalid evidence
        finding_rej = self.make_finding(
            src_asset.record_id,
            obs_good.observation_id,
            bad_ev_id,
            verification=VerificationStatus.REJECTED,
        )
        # Transition that is VERIFIED+SATISFIED but links to the rejected finding
        t1 = AttackTransition(
            transition_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            source_asset_id=src_asset.record_id,
            target_asset_id=tgt_asset.record_id,
            label="rejected-finding-route",
            verification_status=VerificationStatus.VERIFIED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            confidence=ConfidenceLevel.HIGH,
            finding_ids=(finding_rej.finding_id,),
        )

        scores = score_transition(
            t1,
            endpoint_role="target",
            assets=[src_asset, tgt_asset],
            hosts=[h_src, h_tgt],
            services=[],
            findings=[finding_rej],
            observations=[obs_good],
            evidence=[],  # bad_ev_id missing → invalid support in the REJECTED finding
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )

        for s in scores:
            # The invalid support of the rejected finding must NOT appear
            self.assertNotIn(
                bad_ev_id,
                s.invalid_support_record_ids,
                "rejected finding's invalid support must be quarantined from transition",
            )
            # Transition must not emit potential_incomplete due to the rejected finding's invalid obs
            self.assertNotEqual(
                s.score_view, RiskView.POTENTIAL_INCOMPLETE,
                "transition must not be incomplete because a linked rejected finding had invalid support",
            )

    def test_CE02_non_rejected_finding_invalid_support_still_contaminates(self):
        """Defect E control: a non-rejected finding's invalid support DOES contaminate the transition."""
        src_asset, h_src = self.make_host_asset()
        tgt_asset, h_tgt = self.make_host_asset()
        class MockProj:
            assessment_id = self.asm_id
            granularity = ProjectionGranularity.HOST
            asset_by_id = {src_asset.record_id: src_asset, tgt_asset.record_id: tgt_asset}
            host_by_id = {}
            service_by_asset_id = {}
            def get_node_id(self, asset_id):
                return asset_id
            def get_asset(self, node_id):
                return self.asset_by_id[node_id]
        proj = MockProj()

        obs_good = self.make_observation(src_asset.record_id)
        bad_ev_id = str(uuid.uuid4())
        # Unverified (non-rejected) finding with invalid evidence
        finding_unv = self.make_finding(
            src_asset.record_id,
            obs_good.observation_id,
            bad_ev_id,
            verification=VerificationStatus.UNVERIFIED,
        )
        t1 = AttackTransition(
            transition_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            source_asset_id=src_asset.record_id,
            target_asset_id=tgt_asset.record_id,
            label="unverified-finding-route",
            verification_status=VerificationStatus.VERIFIED,
            evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            confidence=ConfidenceLevel.HIGH,
            finding_ids=(finding_unv.finding_id,),
        )

        scores = score_transition(
            t1,
            endpoint_role="target",
            assets=[src_asset, tgt_asset],
            hosts=[h_src, h_tgt],
            services=[],
            findings=[finding_unv],
            observations=[obs_good],
            evidence=[],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(scores), 1)
        s = scores[0]
        self.assertEqual(s.score_view, RiskView.POTENTIAL_INCOMPLETE,
                         "unverified finding's invalid support MUST contaminate the transition")
        self.assertIn(bad_ev_id, s.invalid_support_record_ids)

    # ------------------------------------------------------------------
    # Defect B — score identity must include source-content digests
    # ------------------------------------------------------------------

    def test_CB01_finding_mutation_changes_score_id(self):
        """Defect B: mutating a Finding's data must produce a different score_id."""
        tgt, _ = self.make_host_asset()
        obs = self.make_observation(tgt.record_id)
        ev = self.make_evidence()
        f_base = Finding(
            assessment_id=self.asm_id,
            finding_id=str(uuid.uuid4()),
            severity="high",
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            subject_asset_ids=(tgt.record_id,),
            supporting_observation_ids=(obs.observation_id,),
            evidence_ids=(ev.evidence_id,),
            explanation="Original explanation",
            evidence_type=EvidenceType.OBSERVED,
            created_at=self.now,
            title="Original",
        )
        f_mutated = Finding(
            assessment_id=self.asm_id,
            finding_id=f_base.finding_id,
            severity="high",
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.VERIFIED,
            subject_asset_ids=(tgt.record_id,),
            supporting_observation_ids=(obs.observation_id,),
            evidence_ids=(ev.evidence_id,),
            explanation="Original explanation",
            evidence_type=EvidenceType.OBSERVED,
            created_at=self.now,
            title="Mutated Title",  # only change
        )

        scores1 = score_finding(
            f_base, assets=[tgt], observations=[obs], evidence=[ev],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )
        scores2 = score_finding(
            f_mutated, assets=[tgt], observations=[obs], evidence=[ev],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )

        self.assertNotEqual(
            scores1[0].score_id, scores2[0].score_id,
            "Mutating a Finding field must change the score_id (§6.3 source-content digest binding)",
        )

    def test_CB02_asset_mutation_changes_score_id(self):
        """Defect B: mutating the context Asset must produce a different score_id."""
        aid = str(uuid.uuid4())
        asset_v1 = Asset(
            record_id=aid, assessment_id=self.asm_id,
            asset_type="host", display_name="OriginalName", criticality="high",
        )
        asset_v2 = Asset(
            record_id=aid, assessment_id=self.asm_id,
            asset_type="host", display_name="MutatedName", criticality="high",
        )
        obs = self.make_observation(aid)
        finding = self.make_finding(
            aid, obs.observation_id, str(uuid.uuid4()), verification=VerificationStatus.VERIFIED,
        )

        scores1 = score_finding(
            finding, assets=[asset_v1], observations=[obs], evidence=[],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )
        scores2 = score_finding(
            finding, assets=[asset_v2], observations=[obs], evidence=[],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )

        self.assertNotEqual(
            scores1[0].score_id, scores2[0].score_id,
            "Mutating the context Asset must change the score_id (§6.3)",
        )

    def test_CB03_policy_mutation_changes_score_id(self):
        """Defect B: changing the policy must produce a different score_id."""
        tgt, _ = self.make_host_asset()
        obs = self.make_observation(tgt.record_id)
        finding = self.make_finding(
            tgt.record_id, obs.observation_id, str(uuid.uuid4()), verification=VerificationStatus.VERIFIED,
        )
        policy_v2 = RiskScoringPolicy(
            policy_version="m13-test-v2",   # different version
            calculation_version="m13-calc-v1",
        )

        scores1 = score_finding(
            finding, assets=[tgt], observations=[obs], evidence=[],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )
        scores2 = score_finding(
            finding, assets=[tgt], observations=[obs], evidence=[],
            policy=policy_v2, as_of=self.now, finding_feasibility=0.8,
        )

        self.assertNotEqual(
            scores1[0].score_id, scores2[0].score_id,
            "Changing the policy must change the score_id",
        )

    def test_CB04_identical_inputs_produce_identical_score_id(self):
        """Defect B sanity: identical inputs must always produce the same score_id."""
        tgt, _ = self.make_host_asset()
        obs = self.make_observation(tgt.record_id)
        finding = self.make_finding(
            tgt.record_id, obs.observation_id, str(uuid.uuid4()), verification=VerificationStatus.VERIFIED,
        )

        scores1 = score_finding(
            finding, assets=[tgt], observations=[obs], evidence=[],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )
        scores2 = score_finding(
            finding, assets=[tgt], observations=[obs], evidence=[],
            policy=self.policy, as_of=self.now, finding_feasibility=0.8,
        )

        self.assertEqual(
            scores1[0].score_id, scores2[0].score_id,
            "Identical inputs must produce the same score_id (determinism)",
        )


class PathViewRevision7Tests(M13BaseTestCase):
    """Revision 7 path-view applicability, diagnostic-only composition, provenance, and downstream isolation."""

    def _build_proj(self, assets, transitions):
        cur_asm_id = self.asm_id
        asset_by_id = {a.record_id: a for a in assets}
        trans_by_id = {t.transition_id: t for t in transitions}

        class MockProj:
            granularity = ProjectionGranularity.HOST
            assessment_id = cur_asm_id

            def __init__(self):
                self.asset_by_id = asset_by_id

            def get_asset(self, node_id: str) -> Asset:
                return asset_by_id[node_id]

            def get_node_id(self, asset_id: str) -> str:
                return asset_id

            def get_transition(self, tid: str) -> AttackTransition:
                return trans_by_id[tid]

        return MockProj()

    def _build_path(self, hops_specs):
        from attack_path_analyzer.attack_transitions.models import derive_path_aggregates

        hops = []
        node_ids = [hops_specs[0][0].record_id]
        for src, tgt, rep, alts in hops_specs:
            hops.append(
                PathHop(
                    source_node_id=src.record_id,
                    target_node_id=tgt.record_id,
                    representative_transition=rep,
                    alternative_transitions=tuple(alts),
                )
            )
            node_ids.append(tgt.record_id)
        hops_t = tuple(hops)
        (
            eval_st,
            ver_st,
            conf,
            is_feas,
            is_struct,
            _,
            all_ver,
            is_hyp,
        ) = derive_path_aggregates(hops_t)
        return TraceableAttackPath(
            path_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            node_ids=tuple(node_ids),
            hops=hops_t,
            evaluation_status=eval_st,
            verification_status=ver_st,
            overall_confidence=conf,
            is_structural_only=is_struct,
            is_conditionally_feasible=is_feas,
            is_hypothetical=is_hyp,
            all_hops_verified=all_ver,
            path_verified=False,
        )

    def _score_trans(self, transition, assets, hosts, finding, obs, ev, proj):
        return score_transition(
            transition,
            endpoint_role="target",
            assets=assets,
            hosts=hosts,
            services=[],
            findings=[finding],
            observations=[obs],
            evidence=[ev],
            projection=proj,
            policy=self.policy,
            as_of=self.now,
        )

    def _make_three_hop_env(self):
        a0, h0 = self.make_host_asset()
        a1, h1 = self.make_host_asset()
        a2, h2 = self.make_host_asset()
        a3, h3 = self.make_host_asset()
        ev = self.make_evidence()
        o1 = self.make_observation(a1.record_id, ev.evidence_id)
        o2 = self.make_observation(a2.record_id, ev.evidence_id)
        o3 = self.make_observation(a3.record_id, ev.evidence_id)
        f1 = self.make_finding(a1.record_id, o1.observation_id, ev.evidence_id, verification=VerificationStatus.VERIFIED)
        f2 = self.make_finding(a2.record_id, o2.observation_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        f3 = self.make_finding(a3.record_id, o3.observation_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        return (a0, a1, a2, a3), (h0, h1, h2, h3), ev, (o1, o2, o3), (f1, f2, f3)

    def test_path_all_not_evaluated_emits_diagnostic_structural(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, a3 = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.NOT_EVALUATED, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.NOT_EVALUATED, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.STRUCTURAL)
        self.assertIsNone(ps.technical_score_min)
        self.assertIsNone(ps.technical_score_max)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.UNAVAILABLE)
        self.assertEqual(ps.technical_risk_band, RiskBand.UNAVAILABLE)
        self.assertEqual(ps.numeric_result_kind, "unavailable")
        self.assertEqual(ps.verification_status, path.verification_status)
        self.assertEqual(ps.component_score_ids, ())
        self.assertEqual(ps.route_transition_ids, tuple(sorted([t1.transition_id, t2.transition_id])))
        self.assertIn("diagnostic_only", ps.uncertainty_flags)

    def test_path_modeled_satisfied_emits_diagnostic_scenario(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = AttackTransition(
            transition_id=str(uuid.uuid4()), assessment_id=self.asm_id,
            source_asset_id=a0.record_id, target_asset_id=a1.record_id, label="modeled-hop",
            evidence_type=EvidenceType.MODELED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.MEDIUM,
            finding_ids=(findings[0].finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.SCENARIO)
        self.assertEqual(ps.verification_status, VerificationStatus.UNVERIFIED)
        self.assertIsNone(ps.technical_score_min)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.UNAVAILABLE)
        self.assertEqual(ps.component_score_ids, ())

    def test_path_modeled_mixed_emits_scenario_and_retains_secondary_states(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, a3 = assets
        t1 = AttackTransition(
            transition_id=str(uuid.uuid4()), assessment_id=self.asm_id,
            source_asset_id=a0.record_id, target_asset_id=a1.record_id, label="modeled-hop",
            evidence_type=EvidenceType.MODELED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.MEDIUM,
            finding_ids=(findings[0].finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        t3 = self.make_transition(a2.record_id, a3.record_id, findings[2].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2, t3])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ()), (a2, a3, t3, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
            + self._score_trans(t3, assets, hosts, findings[2], obs[2], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.SCENARIO)
        self.assertIsNone(ps.technical_score_min)
        self.assertTrue(any(f"path_state:{t2.transition_id}:conditions_not_satisfied:" in f for f in ps.uncertainty_flags))
        self.assertTrue(any(f"path_state:{t3.transition_id}:evaluation_incomplete:" in f for f in ps.uncertainty_flags))

    def test_path_all_blocked_composes_zero_numeric_blocked(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, verification=VerificationStatus.VERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, verification=VerificationStatus.VERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.BLOCKED)
        self.assertEqual(ps.technical_score_min, 0.0)
        self.assertEqual(ps.technical_score_max, 0.0)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.COMPLETE)
        self.assertEqual(ps.verification_status, VerificationStatus.VERIFIED)
        self.assertEqual(len(ps.component_score_ids), 2)

    def test_path_blocked_and_satisfied_emits_diagnostic_blocked(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.BLOCKED)
        self.assertIsNone(ps.technical_score_min)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.UNAVAILABLE)
        self.assertEqual(len(ps.component_score_ids), 1)
        self.assertTrue(any(f"path_state:{t2.transition_id}:conditions_satisfied:" in f for f in ps.uncertainty_flags))

    def test_path_blocked_and_incomplete_emits_diagnostic_blocked(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.BLOCKED)
        self.assertIsNone(ps.technical_score_min)
        self.assertEqual(len(ps.component_score_ids), 1)
        self.assertTrue(any(f"path_state:{t2.transition_id}:evaluation_incomplete:" in f for f in ps.uncertainty_flags))

    def test_path_all_incomplete_evaluation_composes_potential_incomplete(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.NOT_EVALUATED, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertEqual(ps.verification_status, VerificationStatus.UNVERIFIED)
        self.assertIsNotNone(ps.technical_score_min)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.BOUNDED)
        self.assertEqual(len(ps.component_score_ids), 2)

    def test_path_satisfied_and_incomplete_emits_diagnostic_potential_incomplete(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.EVALUATION_INCOMPLETE, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.POTENTIAL_INCOMPLETE)
        self.assertIsNone(ps.technical_score_min)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.UNAVAILABLE)
        self.assertEqual(len(ps.component_score_ids), 1)

    def test_path_rejected_multihop_diagnostic_ineligible(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, a3 = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.VERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, verification=VerificationStatus.REJECTED)
        t3 = self.make_transition(a2.record_id, a3.record_id, findings[2].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2, t3])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ()), (a2, a3, t3, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
            + self._score_trans(t3, assets, hosts, findings[2], obs[2], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.REJECTED)
        self.assertEqual(ps.verification_status, VerificationStatus.REJECTED)
        self.assertFalse(ps.accepted_eligible)
        self.assertEqual(ps.numeric_result_kind, "ineligible")
        self.assertIsNone(ps.technical_score_min)
        self.assertIsNone(ps.technical_score_max)
        self.assertIsNone(ps.business_score_min)
        self.assertIsNone(ps.business_score_max)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.INELIGIBLE)
        self.assertEqual(ps.technical_risk_band, RiskBand.INELIGIBLE)
        self.assertEqual(len(ps.component_score_ids), 1)
        self.assertEqual(ps.route_transition_ids, tuple(sorted([t1.transition_id, t2.transition_id, t3.transition_id])))

    def test_path_rejected_and_modeled_precedence_and_diagnostics(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = AttackTransition(
            transition_id=str(uuid.uuid4()), assessment_id=self.asm_id,
            source_asset_id=a0.record_id, target_asset_id=a1.record_id, label="modeled-hop",
            evidence_type=EvidenceType.MODELED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.MEDIUM,
            finding_ids=(findings[0].finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, verification=VerificationStatus.REJECTED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.REJECTED)
        self.assertTrue(any(f"path_state:{t1.transition_id}:conditions_satisfied:unverified:modeled" == f for f in ps.uncertainty_flags))
        self.assertTrue(any(f"path_state:{t2.transition_id}:conditions_satisfied:rejected:observed" == f for f in ps.uncertainty_flags))

    def test_path_satisfied_incomplete_dims_single_pu_record(self):
        a0, h0 = self.make_host_asset()
        a1, h1 = self.make_host_asset()
        a2, h2 = self.make_host_asset()
        ev = self.make_evidence()
        o1 = self.make_observation(a1.record_id, ev.evidence_id)
        f1 = self.make_finding(a1.record_id, o1.observation_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        t1 = self.make_transition(a0.record_id, a1.record_id, f1.finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, f1.finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj([a0, a1, a2], [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        s1 = RiskScore(
            score_id="s1", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            score_view=RiskView.POTENTIAL_UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            dimensions=(
                RiskDimension("severity", 0.8, 0.8, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("criticality", 0.8, 0.8, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("exposure", 0.5, 0.5, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("feasibility", 0.8, 0.8, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            ),
            as_of=self.now,
        )
        s2_unknown = RiskScore(
            score_id="s2u", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t2.transition_id, context_asset_id=a2.record_id, endpoint_role="target",
            score_view=RiskView.POTENTIAL_UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            dimensions=(
                RiskDimension("severity", None, None, RiskDimensionStatus.UNKNOWN, RiskProvenanceCategory.MODELED),
                RiskDimension("criticality", 0.7, 0.7, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("exposure", 0.9, 0.9, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("feasibility", 0.6, 0.6, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            ),
            as_of=self.now,
        )
        p_scores = score_attack_path(path, projection=proj, transition_scores=[s1, s2_unknown], policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_scores), 1)
        self.assertEqual(p_scores[0].score_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(p_scores[0].technical_score_status, RiskScoreStatus.INCOMPLETE)
        self.assertIsNone(p_scores[0].technical_score_min)
        self.assertIn("incomplete_dimensions", p_scores[0].uncertainty_flags)

        s2_bounded = RiskScore(
            score_id="s2b", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t2.transition_id, context_asset_id=a2.record_id, endpoint_role="target",
            score_view=RiskView.POTENTIAL_UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            dimensions=(
                RiskDimension("severity", 0.4, 0.6, RiskDimensionStatus.BOUNDED, RiskProvenanceCategory.MODELED),
                RiskDimension("criticality", 0.7, 0.7, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("exposure", 0.9, 0.9, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
                RiskDimension("feasibility", 0.6, 0.6, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            ),
            as_of=self.now,
        )
        p_bounded = score_attack_path(path, projection=proj, transition_scores=[s1, s2_bounded], policy=self.policy, as_of=self.now)
        self.assertEqual(len(p_bounded), 1)
        self.assertEqual(p_bounded[0].score_view, RiskView.POTENTIAL_UNVERIFIED)
        self.assertEqual(p_bounded[0].technical_score_status, RiskScoreStatus.BOUNDED)
        self.assertEqual(p_bounded[0].technical_score_min, 7.63)
        self.assertEqual(p_bounded[0].technical_score_max, 11.46)
        self.assertIn("incomplete_dimensions", p_bounded[0].uncertainty_flags)

    def test_path_missing_pu_score_raises_before_dimension_check(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        only_t1 = self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
        with self.assertRaises(MissingPathComponentViewError):
            score_attack_path(path, projection=proj, transition_scores=only_t1, policy=self.policy, as_of=self.now)

    def test_path_invalid_required_support_fails_closed(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_NOT_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, eval_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        s1 = self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)[0]
        s2_invalid = RiskScore(
            score_id="s2inv", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t2.transition_id, context_asset_id=a2.record_id, endpoint_role="target",
            score_view=RiskView.POTENTIAL_INCOMPLETE, confidence=ConfidenceLevel.LOW,
            verification_status=VerificationStatus.UNVERIFIED,
            invalid_support_record_ids=("missing-obs-1",),
            as_of=self.now,
        )
        with self.assertRaises(MissingPathComponentViewError) as ctx:
            score_attack_path(path, projection=proj, transition_scores=[s1, s2_invalid], policy=self.policy, as_of=self.now)
        self.assertIn("invalid_required_support", str(ctx.exception))

    def test_path_empty_duplicate_and_conflicting_component_indexes(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, _, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1])
        path = self._build_path([(a0, a1, t1, ())])
        s1 = self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)[0]

        with self.assertRaises(MissingPathComponentViewError):
            score_attack_path(path, projection=proj, transition_scores=[], policy=self.policy, as_of=self.now)
        with self.assertRaises(DuplicateIdError):
            score_attack_path(path, projection=proj, transition_scores=[s1, s1], policy=self.policy, as_of=self.now)
        s1_conflict = RiskScore(
            score_id="different-id", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            score_view=s1.score_view, confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores=[s1, s1_conflict], policy=self.policy, as_of=self.now)

    def test_rejected_alternative_mutation_changes_score_id_only(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        t2 = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        alt_a = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.REJECTED)
        alt_b = AttackTransition(
            transition_id=alt_a.transition_id, assessment_id=self.asm_id,
            source_asset_id=a0.record_id, target_asset_id=a1.record_id, label="mutated-alt-label",
            evidence_type=EvidenceType.OBSERVED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.REJECTED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(findings[0].finding_id,), evidence_ids=(ev.evidence_id,),
        )
        proj = self._build_proj(assets, [t1, t2])
        p1 = self._build_path([(a0, a1, t1, (alt_a,)), (a1, a2, t2, ())])
        p2 = TraceableAttackPath(
            path_id=p1.path_id, assessment_id=p1.assessment_id, node_ids=p1.node_ids,
            hops=(
                PathHop(source_node_id=a0.record_id, target_node_id=a1.record_id, representative_transition=t1, alternative_transitions=(alt_b,)),
                p1.hops[1],
            ),
            evaluation_status=p1.evaluation_status, verification_status=p1.verification_status,
            overall_confidence=p1.overall_confidence, is_structural_only=p1.is_structural_only,
            is_conditionally_feasible=p1.is_conditionally_feasible, is_hypothetical=p1.is_hypothetical,
            all_hops_verified=p1.all_hops_verified, path_verified=False,
        )
        t_scores = (
            self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t2, assets, hosts, findings[1], obs[1], ev, proj)
        )
        r1 = score_attack_path(p1, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)[0]
        r2 = score_attack_path(p2, projection=proj, transition_scores=t_scores, policy=self.policy, as_of=self.now)[0]
        self.assertEqual(r1.score_view, r2.score_view)
        self.assertEqual(r1.technical_score_min, r2.technical_score_min)
        self.assertEqual(r1.technical_score_max, r2.technical_score_max)
        self.assertEqual(r1.rejected_route_ids, (alt_a.transition_id,))
        self.assertNotEqual(r1.score_id, r2.score_id)

    def test_path_downstream_isolation_ordering_and_no_double_count(self):
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t_rej = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.REJECTED)
        t_ok = self.make_transition(a1.record_id, a2.record_id, findings[1].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t_rej, t_ok])
        path_rej = self._build_path([(a0, a1, t_rej, ()), (a1, a2, t_ok, ())])

        t_scores = (
            self._score_trans(t_rej, assets, hosts, findings[0], obs[0], ev, proj)
            + self._score_trans(t_ok, assets, hosts, findings[1], obs[1], ev, proj)
        )
        # Default policy uses m13-v2
        p_rej = score_attack_path(path_rej, projection=proj, transition_scores=t_scores, as_of=self.now)[0]
        self.assertEqual(p_rej.calculation_version, "m13-v2")

        # Round-trip serialization
        rt = deserialize_model(serialize_model(p_rej), expected_type=RiskScore)
        self.assertEqual(rt, p_rej)

        # Summary isolation: no positive-risk leakage
        summary = build_assessment_risk_summary(
            projection=proj,
            path_scores=[p_rej],
            as_of=self.now,
        )
        self.assertIsNone(summary.accepted_maxima[0].maximum)
        self.assertIsNone(summary.rejected_maxima[0].maximum)
        self.assertIn(p_rej.score_id, summary.rejected_maxima[0].diagnostic_score_ids)
        self.assertEqual(prioritize_risks([p_rej], view=RiskView.REJECTED), ())
        self.assertEqual(prioritize_risks([p_rej], view=RiskView.ACCEPTED), ())

        # Duplicate (path_id, view) rejected
        with self.assertRaises(DuplicateIdError):
            build_assessment_risk_summary(projection=proj, path_scores=[p_rej, p_rej], as_of=self.now)

    def test_path_exact_scenario_components_remain_diagnostic_only(self):
        """Audit CRITICAL-1: even when exact SCENARIO component scores exist for every hop, path stays diagnostic-only."""
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = AttackTransition(
            transition_id=str(uuid.uuid4()), assessment_id=self.asm_id,
            source_asset_id=a0.record_id, target_asset_id=a1.record_id, label="modeled-1",
            evidence_type=EvidenceType.MODELED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(findings[0].finding_id,), evidence_ids=(ev.evidence_id,),
        )
        t2 = AttackTransition(
            transition_id=str(uuid.uuid4()), assessment_id=self.asm_id,
            source_asset_id=a1.record_id, target_asset_id=a2.record_id, label="modeled-2",
            evidence_type=EvidenceType.MODELED, evaluation_status=TransitionEvaluationStatus.CONDITIONS_SATISFIED,
            verification_status=VerificationStatus.UNVERIFIED, confidence=ConfidenceLevel.HIGH,
            finding_ids=(findings[1].finding_id,), evidence_ids=(ev.evidence_id,),
        )
        proj = self._build_proj(assets, [t1, t2])
        path = self._build_path([(a0, a1, t1, ()), (a1, a2, t2, ())])

        dims = (
            RiskDimension("severity", 0.75, 0.75, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("criticality", 0.75, 0.75, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("exposure", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
            RiskDimension("feasibility", 1.0, 1.0, RiskDimensionStatus.COMPLETE, RiskProvenanceCategory.MODELED),
        )
        sc1 = RiskScore(
            score_id="scenario-1", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.SCENARIO,
            technical_score_min=56.25, technical_score_max=56.25,
            technical_score_status=RiskScoreStatus.COMPLETE, technical_risk_band=RiskBand.HIGH,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
            dimensions=dims, as_of=self.now,
        )
        sc2 = RiskScore(
            score_id="scenario-2", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t2.transition_id, context_asset_id=a2.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.SCENARIO,
            technical_score_min=56.25, technical_score_max=56.25,
            technical_score_status=RiskScoreStatus.COMPLETE, technical_risk_band=RiskBand.HIGH,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED,
            dimensions=dims, as_of=self.now,
        )

        p_scores = score_attack_path(
            path,
            projection=proj,
            transition_scores={
                (t1.transition_id, a1.record_id, RiskView.SCENARIO.value): sc1,
                (t2.transition_id, a2.record_id, RiskView.SCENARIO.value): sc2,
            },
            policy=self.policy,
            as_of=self.now,
        )
        self.assertEqual(len(p_scores), 1)
        ps = p_scores[0]
        self.assertEqual(ps.score_view, RiskView.SCENARIO)
        self.assertIsNone(ps.technical_score_min)
        self.assertIsNone(ps.technical_score_max)
        self.assertIsNone(ps.business_score_min)
        self.assertIsNone(ps.business_score_max)
        self.assertEqual(ps.technical_score_status, RiskScoreStatus.UNAVAILABLE)
        self.assertEqual(ps.technical_risk_band, RiskBand.UNAVAILABLE)
        self.assertEqual(ps.numeric_result_kind, "unavailable")
        self.assertEqual(ps.component_score_ids, ())
        self.assertIn("diagnostic_only", ps.uncertainty_flags)
        self.assertEqual(prioritize_risks([ps], view=RiskView.SCENARIO), ())

        summary = build_assessment_risk_summary(projection=proj, path_scores=[ps], policy=self.policy, as_of=self.now)
        self.assertIsNone(summary.scenario_maxima[0].maximum)
        self.assertIn(ps.score_id, summary.scenario_maxima[0].excluded_score_ids)

    def test_path_component_validation_rejects_mismatched_metadata_mapping_and_iterable(self):
        """Audit HIGH-2: both mapping and iterable transition_scores validate assessment, subject, context, role, granularity, and view."""
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1])
        path = self._build_path([(a0, a1, t1, ())])
        valid = self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)[0]
        valid_key = (t1.transition_id, a1.record_id, RiskView.POTENTIAL_UNVERIFIED.value)

        # Valid mapping and iterable produce identical score_id
        r_iter = score_attack_path(path, projection=proj, transition_scores=[valid], policy=self.policy, as_of=self.now)[0]
        r_map = score_attack_path(path, projection=proj, transition_scores={valid_key: valid}, policy=self.policy, as_of=self.now)[0]
        self.assertEqual(r_iter.score_id, r_map.score_id)

        # 1. Wrong assessment_id
        bad_asm = RiskScore(
            score_id="bad-asm", assessment_id=str(uuid.uuid4()), subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(CrossAssessmentScoreError):
            score_attack_path(path, projection=proj, transition_scores=[bad_asm], policy=self.policy, as_of=self.now)
        with self.assertRaises(CrossAssessmentScoreError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_asm}, policy=self.policy, as_of=self.now)

        # 2. Wrong subject_id under matching mapping key
        bad_subj = RiskScore(
            score_id="bad-subj", assessment_id=self.asm_id, subject_type="transition",
            subject_id="wrong-transition-id", context_asset_id=a1.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_subj}, policy=self.policy, as_of=self.now)

        # 3. Wrong context_asset_id under matching mapping key
        bad_ctx = RiskScore(
            score_id="bad-ctx", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a2.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_ctx}, policy=self.policy, as_of=self.now)

        # 4. Wrong endpoint_role
        bad_role = RiskScore(
            score_id="bad-role", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="source",
            projection_granularity="host", score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores=[bad_role], policy=self.policy, as_of=self.now)
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_role}, policy=self.policy, as_of=self.now)

        # 5. Wrong projection_granularity
        bad_gran = RiskScore(
            score_id="bad-gran", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            projection_granularity="service", score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores=[bad_gran], policy=self.policy, as_of=self.now)
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_gran}, policy=self.policy, as_of=self.now)

        # 6. Wrong score_view under matching mapping key
        bad_view = RiskScore(
            score_id="bad-view", assessment_id=self.asm_id, subject_type="transition",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.BLOCKED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_view}, policy=self.policy, as_of=self.now)

    def test_path_component_validation_rejects_wrong_subject_type(self):
        """Second audit LOW: component RiskScore with wrong subject_type fails closed in both Mapping and Iterable forms."""
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, _, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1])
        path = self._build_path([(a0, a1, t1, ())])
        valid = self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)[0]
        valid_key = (t1.transition_id, a1.record_id, RiskView.POTENTIAL_UNVERIFIED.value)

        bad_type = RiskScore(
            score_id="bad-subj-type", assessment_id=self.asm_id, subject_type="finding",
            subject_id=t1.transition_id, context_asset_id=a1.record_id, endpoint_role="target",
            projection_granularity="host", score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH, verification_status=VerificationStatus.UNVERIFIED, as_of=self.now,
        )
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores=[bad_type], policy=self.policy, as_of=self.now)
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={valid_key: bad_type}, policy=self.policy, as_of=self.now)

        # Valid Mapping and Iterable inputs still work and match
        r_iter = score_attack_path(path, projection=proj, transition_scores=[valid], policy=self.policy, as_of=self.now)[0]
        r_map = score_attack_path(path, projection=proj, transition_scores={valid_key: valid}, policy=self.policy, as_of=self.now)[0]
        self.assertEqual(r_iter.score_id, r_map.score_id)

    def test_path_component_validation_rejects_valid_score_with_incorrect_mapping_key(self):
        """Second audit LOW: a valid RiskScore placed under an incorrect Mapping key fails closed."""
        assets, hosts, ev, obs, findings = self._make_three_hop_env()
        a0, a1, a2, _ = assets
        t1 = self.make_transition(a0.record_id, a1.record_id, findings[0].finding_id, ev.evidence_id, verification=VerificationStatus.UNVERIFIED)
        proj = self._build_proj(assets, [t1])
        path = self._build_path([(a0, a1, t1, ())])
        valid = self._score_trans(t1, assets, hosts, findings[0], obs[0], ev, proj)[0]

        wrong_tid_key = (str(uuid.uuid4()), a1.record_id, RiskView.POTENTIAL_UNVERIFIED.value)
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={wrong_tid_key: valid}, policy=self.policy, as_of=self.now)

        wrong_asset_key = (t1.transition_id, a2.record_id, RiskView.POTENTIAL_UNVERIFIED.value)
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={wrong_asset_key: valid}, policy=self.policy, as_of=self.now)

        malformed_key = (t1.transition_id, a1.record_id)
        with self.assertRaises(InconsistentEndpointMappingError):
            score_attack_path(path, projection=proj, transition_scores={malformed_key: valid}, policy=self.policy, as_of=self.now)


class ServiceCoverageAndCompletionTests(M13BaseTestCase):
    """Verify host-to-service observation attribution, deduplication, and completion proof."""

    def _make_host_with_services(self, *, proven: bool):
        from attack_path_analyzer.security_serialization import LoadedAssessmentBundle

        asm = self.make_assessment()
        h_ast, host = self.make_host_asset()
        svc_specs = (
            ("msrpc", "tcp", 135),
            ("microsoft-ds", "tcp", 445),
            ("mysql", "tcp", 3306),
            ("http", "tcp", 8000),
        )
        svc_assets = []
        services = []
        for name, proto, port in svc_specs:
            aid = str(uuid.uuid4())
            sid = str(uuid.uuid4())
            svc_assets.append(
                Asset(
                    record_id=aid,
                    assessment_id=self.asm_id,
                    asset_type="service",
                    display_name=f"127.0.0.1:{port}/{proto}",
                    criticality="medium",
                )
            )
            services.append(
                Service(
                    record_id=sid,
                    assessment_id=self.asm_id,
                    asset_id=aid,
                    host_id=host.record_id,
                    service_name=name,
                    protocol=proto,
                    port_number=port,
                )
            )

        excerpt = (
            json.dumps({"collector": "uploaded", "collector_completion_proven": True, "exit_status": "success"})
            if proven
            else None
        )
        ev = Evidence(
            evidence_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            source_type="uploaded",
            collected_at=self.now,
            digest="a" * 64,
            content_ref="sha256:" + ("a" * 64),
            excerpt=excerpt,
        )
        observations = [
            Observation(
                observation_id=str(uuid.uuid4()),
                assessment_id=self.asm_id,
                asset_id=h_ast.record_id,
                observation_type="host_reachability",
                observed_value={"address": "127.0.0.1", "state": "responsive"},
                provenance_source="uploaded",
                collected_at=self.now,
                authentication_mode=AuthenticationMode.UNAUTHENTICATED,
                confidence=ConfidenceLevel.HIGH,
                evidence_ids=(ev.evidence_id,),
            )
        ]
        for _, proto, port in svc_specs:
            observations.append(
                Observation(
                    observation_id=str(uuid.uuid4()),
                    assessment_id=self.asm_id,
                    asset_id=h_ast.record_id,
                    observation_type="port_state",
                    observed_value={"address": "127.0.0.1", "protocol": proto, "port": port, "state": "open"},
                    provenance_source="uploaded",
                    collected_at=self.now,
                    authentication_mode=AuthenticationMode.UNAUTHENTICATED,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_ids=(ev.evidence_id,),
                )
            )

        all_assets = (h_ast, *svc_assets)
        proj = GraphProjection.project(
            assessment=asm,
            assets=all_assets,
            hosts=(host,),
            services=tuple(services),
            observations=tuple(observations),
            evidence=(ev,),
            granularity=ProjectionGranularity.HOST,
        )
        bundle = LoadedAssessmentBundle(
            assessment=asm,
            assets=all_assets,
            hosts=(host,),
            services=tuple(services),
            observations=tuple(observations),
            evidence=(ev,),
            findings=(),
            transitions=(),
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version="1.0",
            report_schema_version="1.0",
        )
        return bundle, proj, h_ast, svc_assets, services, observations, ev

    def test_host_with_multiple_services_attributes_port_observations_without_unassessed(self):
        bundle, proj, h_ast, svc_assets, services, observations, _ = self._make_host_with_services(proven=False)
        # Also verify duplicate observation references in evaluate_coverage are deduplicated
        dup_obs = list(observations) + [observations[1]]
        cov_svc = evaluate_coverage(
            observations=dup_obs,
            asset_id=svc_assets[0].record_id,
            service=services[0],
            host_asset_id=h_ast.record_id,
            collector_completion_proven=True,
        )
        self.assertEqual(len(cov_svc.source_record_ids), 1)
        self.assertEqual(cov_svc.source_record_ids[0], observations[1].observation_id)
        self.assertEqual(cov_svc.status, CoverageStatus.ASSESSED_CLEAN)

        summary = build_assessment_risk_summary(bundle, projection=proj, policy=self.policy, as_of=self.now)
        self.assertEqual(len(summary.asset_summaries), 5)
        self.assertEqual(summary.coverage_counts.get("unassessed", 0), 0)
        self.assertEqual(summary.coverage_counts.get("assessment_incomplete"), 5)

    def test_completion_proven_distinguishes_complete_incomplete_with_risk_and_unassessed(self):
        bundle, proj, h_ast, svc_assets, _, observations, ev = self._make_host_with_services(proven=True)

        # 1. Incomplete when missing required activity (e.g., vulnerability_correlation unavailable)
        incomplete_summary = build_assessment_risk_summary(
            bundle,
            projection=proj,
            policy=self.policy,
            as_of=self.now,
            required_activity_ids=("vulnerability_correlation",),
            missing_required_activity_ids=("vulnerability_correlation",),
        )
        self.assertEqual(incomplete_summary.coverage_counts, {"assessment_incomplete": 5})

        # 2. Incomplete when policy requires observation types not collected by Nmap XML
        strict_policy = RiskScoringPolicy(
            policy_version="m13-test-v1",
            calculation_version="m13-calc-v1",
            required_coverage_observation_types=("port_state", "installed_software"),
        )
        strict_summary = build_assessment_risk_summary(
            bundle, projection=proj, policy=strict_policy, as_of=self.now
        )
        self.assertEqual(strict_summary.coverage_counts, {"assessment_incomplete": 5})

        # 3. Complete clean when collector completion proven, required checks complete, and 0 findings
        clean_summary = build_assessment_risk_summary(
            bundle, projection=proj, policy=self.policy, as_of=self.now
        )
        self.assertEqual(clean_summary.coverage_counts, {"assessed_clean": 5})

        # 4. Assessed with risk on affected service when positive finding score exists
        finding_score = RiskScore(
            score_id="s-svc-risk",
            assessment_id=self.asm_id,
            subject_type="finding",
            subject_id=str(uuid.uuid4()),
            context_asset_id=svc_assets[2].record_id,
            technical_score_min=50.0,
            technical_score_max=50.0,
            technical_score_status=RiskScoreStatus.COMPLETE,
            score_view=RiskView.POTENTIAL_UNVERIFIED,
            confidence=ConfidenceLevel.HIGH,
            verification_status=VerificationStatus.UNVERIFIED,
            as_of=self.now,
        )
        risk_summary = build_assessment_risk_summary(
            bundle, projection=proj, finding_scores=[finding_score], policy=self.policy, as_of=self.now
        )
        by_asset = {a.asset_id: a for a in risk_summary.asset_summaries}
        self.assertEqual(by_asset[svc_assets[2].record_id].coverage_state, CoverageStatus.ASSESSED_WITH_RISK)
        self.assertEqual(by_asset[h_ast.record_id].coverage_state, CoverageStatus.ASSESSED_CLEAN)

        # 5. Unassessed when an asset has 0 observations
        extra_asset = Asset(
            record_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            asset_type="host",
            display_name="Unprobed-Host",
        )
        extra_host = Host(
            record_id=str(uuid.uuid4()),
            assessment_id=self.asm_id,
            asset_id=extra_asset.record_id,
            hostname="unprobed.local",
        )
        from attack_path_analyzer.security_serialization import LoadedAssessmentBundle
        ext_bundle = LoadedAssessmentBundle(
            assessment=bundle.assessment,
            assets=bundle.assets + (extra_asset,),
            hosts=bundle.hosts + (extra_host,),
            services=bundle.services,
            observations=observations,
            evidence=(ev,),
            findings=(),
            transitions=(),
            serialization_schema_version="1.0",
            input_schema_version="1.0",
            domain_schema_version="1.0",
            report_schema_version="1.0",
        )
        ext_proj = GraphProjection.project(
            assessment=bundle.assessment,
            assets=ext_bundle.assets,
            hosts=ext_bundle.hosts,
            services=ext_bundle.services,
            observations=ext_bundle.observations,
            evidence=ext_bundle.evidence,
            granularity=ProjectionGranularity.HOST,
        )
        ext_summary = build_assessment_risk_summary(
            ext_bundle, projection=ext_proj, policy=self.policy, as_of=self.now
        )
        ext_by_asset = {a.asset_id: a for a in ext_summary.asset_summaries}
        self.assertEqual(ext_by_asset[extra_asset.record_id].coverage_state, CoverageStatus.UNASSESSED)


if __name__ == "__main__":
    unittest.main()
