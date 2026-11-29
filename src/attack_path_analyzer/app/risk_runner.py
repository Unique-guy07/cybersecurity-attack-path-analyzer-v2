"""Thin M13 integration wrapper.

All calculations remain in ``attack_path_analyzer.risk_scoring``.  This class
only supplies the already validated M8--M12 records to those functions and
keeps lifecycle views separate for callers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from ..risk_scoring import (
    AssessmentRiskSummary,
    BusinessImpactInput,
    RiskScore,
    RiskScoringPolicy,
    RiskView,
    build_assessment_risk_summary,
    prioritize_risks,
    score_attack_path,
    score_finding,
    score_transition,
)
from ..security_models import VerificationStatus
from ..security_serialization import LoadedAssessmentBundle


class RiskScoringError(RuntimeError):
    """Raised when M13 cannot produce a complete result."""


@dataclass(frozen=True, slots=True)
class RiskScoringResult:
    finding_scores: tuple[RiskScore, ...]
    transition_scores: tuple[RiskScore, ...]
    path_scores: tuple[RiskScore, ...]
    summary: AssessmentRiskSummary
    accepted: tuple[RiskScore, ...]
    potential_unverified: tuple[RiskScore, ...]

    @property
    def prioritized(self) -> Mapping[RiskView, tuple[RiskScore, ...]]:
        return {
            RiskView.ACCEPTED: self.accepted,
            RiskView.POTENTIAL_UNVERIFIED: self.potential_unverified,
        }


def _dedupe_scores(scores: Sequence[RiskScore]) -> tuple[RiskScore, ...]:
    by_id: dict[str, RiskScore] = {}
    for score in scores:
        prior = by_id.get(score.score_id)
        if prior is not None and prior != score:
            raise RiskScoringError(f"M13 returned conflicting score '{score.score_id}'")
        by_id[score.score_id] = score
    return tuple(by_id[key] for key in sorted(by_id))


class RiskScoringRunner:
    """Invoke M13 finding, transition, path, summary, and ranking functions."""

    def __init__(self, policy: RiskScoringPolicy | None = None, *, as_of: datetime | None = None) -> None:
        self.policy = policy or RiskScoringPolicy("m13-default", "m13-v2")
        self.as_of = as_of or datetime.now(timezone.utc)
        if self.as_of.tzinfo is None or self.as_of.utcoffset() is None:
            raise ValueError("as_of must be timezone-aware")

    def run(
        self,
        bundle: LoadedAssessmentBundle,
        projection: Any,
        paths: Sequence[Any] = (),
        *,
        transition_result: Any | None = None,
        business_impact: Sequence[BusinessImpactInput] = (),
        collector_completion_proven: bool | Mapping[str, bool] | None = None,
        required_activity_ids: Sequence[str] = (),
        missing_required_activity_ids: Sequence[str] = (),
    ) -> RiskScoringResult:
        if not isinstance(bundle, LoadedAssessmentBundle):
            raise TypeError("bundle must be a LoadedAssessmentBundle")
        if transition_result is not None:
            paths = transition_result.paths
        if hasattr(paths, "paths"):
            paths = paths.paths
        if getattr(projection, "assessment_id", bundle.assessment.record_id) not in (None, bundle.assessment.record_id):
            raise RiskScoringError("bundle and projection belong to different assessments")
        assets = bundle.assets
        hosts = bundle.hosts
        services = bundle.services
        observations = bundle.observations
        evidence = bundle.evidence
        findings = bundle.findings
        transitions = bundle.transitions
        try:
            finding_scores = _dedupe_scores(tuple(
                score
                for finding in findings
                for score in score_finding(
                    finding,
                    assets=assets,
                    hosts=hosts,
                    services=services,
                    observations=observations,
                    evidence=evidence,
                    transitions=transitions,
                    projection=projection,
                    business_impact=business_impact,
                    policy=self.policy,
                    as_of=self.as_of,
                )
            ))
            include_rejected = bool(getattr(projection, "include_rejected", False))
            active_transitions = tuple(
                transition
                for transition in transitions
                if include_rejected or transition.verification_status != VerificationStatus.REJECTED
            )
            transition_scores = _dedupe_scores(tuple(
                score
                for transition in active_transitions
                for role in ("source", "target")
                for score in score_transition(
                    transition,
                    endpoint_role=role,
                    assets=assets,
                    hosts=hosts,
                    services=services,
                    findings=findings,
                    observations=observations,
                    evidence=evidence,
                    projection=projection,
                    business_impact=business_impact,
                    policy=self.policy,
                    as_of=self.as_of,
                )
            ))
            target_transition_scores = tuple(
                score for score in transition_scores if score.endpoint_role == "target"
            )
            path_scores = _dedupe_scores(tuple(
                score
                for path in paths
                for score in score_attack_path(
                    path,
                    projection=projection,
                    transition_scores=target_transition_scores,
                    business_impact=business_impact,
                    policy=self.policy,
                    as_of=self.as_of,
                )
            ))
            summary = build_assessment_risk_summary(
                bundle,
                projection=projection,
                finding_scores=finding_scores,
                transition_scores=transition_scores,
                path_scores=path_scores,
                business_impact=business_impact,
                policy=self.policy,
                as_of=self.as_of,
                collector_completion_proven=collector_completion_proven,
                required_activity_ids=required_activity_ids,
                missing_required_activity_ids=missing_required_activity_ids,
            )
            all_scores = finding_scores + transition_scores + path_scores
            accepted = prioritize_risks(all_scores, view=RiskView.ACCEPTED)
            potential = prioritize_risks(all_scores, view=RiskView.POTENTIAL_UNVERIFIED)
            return RiskScoringResult(
                finding_scores, transition_scores, path_scores, summary,
                tuple(accepted), tuple(potential),
            )
        except Exception as exc:
            if isinstance(exc, RiskScoringError):
                raise
            raise RiskScoringError(f"M13 risk scoring failed: {exc}") from exc

    score = run


__all__ = ["RiskScoringError", "RiskScoringResult", "RiskScoringRunner"]
