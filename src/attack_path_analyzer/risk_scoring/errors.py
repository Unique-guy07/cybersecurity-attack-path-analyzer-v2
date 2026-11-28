"""Stable exceptions for the opt-in M13 risk-scoring layer."""

from __future__ import annotations

from typing import Iterable


class M13Error(ValueError):
    """Base class for deterministic M13 input and mapping failures."""

    code = "M13-E-ERROR"

    def __init__(self, message: str, *, assessment_id: str | None = None,
                 diagnostic_ids: Iterable[str] = ()) -> None:
        super().__init__(message)
        self.message = message
        self.assessment_id = assessment_id
        self.diagnostic_ids = tuple(sorted(set(diagnostic_ids)))


def _error(name: str, code: str) -> type[M13Error]:
    return type(name, (M13Error,), {"code": code})


MissingServiceHostMappingError = _error("MissingServiceHostMappingError", "M13-E-MISSING-SERVICE-HOST")
MissingProjectedGraphNodeError = _error("MissingProjectedGraphNodeError", "M13-E-MISSING-NODE")
MissingResolvedAssetError = _error("MissingResolvedAssetError", "M13-E-MISSING-ASSET")
CrossAssessmentMappingError = _error("CrossAssessmentMappingError", "M13-E-CROSS-ASSESSMENT")
AmbiguousEndpointMappingError = _error("AmbiguousEndpointMappingError", "M13-E-AMBIGUOUS-ENDPOINT")
UnresolvedEndpointMappingError = _error("UnresolvedEndpointMappingError", "M13-E-UNRESOLVED-ENDPOINT")
UnresolvedSubjectAssetError = _error("UnresolvedSubjectAssetError", "M13-E-UNRESOLVED-SUBJECT")
AmbiguousSubjectContextError = _error("AmbiguousSubjectContextError", "M13-E-AMBIGUOUS-SUBJECT")
InconsistentEndpointMappingError = _error("InconsistentEndpointMappingError", "M13-E-INCONSISTENT-ENDPOINT")
MissingTransitionScoreError = _error("MissingTransitionScoreError", "M13-E-MISSING-TRANSITION-SCORE")
MissingPathComponentViewError = _error("MissingPathComponentViewError", "M13-E-MISSING-PATH-VIEW")
ImpactSubjectMappingError = _error("ImpactSubjectMappingError", "M13-E-IMPACT-SUBJECT-MAPPING")
DuplicateBusinessImpactError = _error("DuplicateBusinessImpactError", "M13-E-DUPLICATE-BUSINESS-IMPACT")
InvalidAsOfError = _error("InvalidAsOfError", "M13-E-INVALID-AS-OF")
InvalidCanonicalValueError = _error("InvalidCanonicalValueError", "M13-E-INVALID-CANONICAL-VALUE")
CrossAssessmentScoreError = _error("CrossAssessmentScoreError", "M13-E-CROSS-ASSESSMENT-SCORE")
DuplicateIdError = _error("DuplicateIdError", "M13-E-DUPLICATE-ID")
InvalidLifecycleError = _error("InvalidLifecycleError", "M13-E-INVALID-LIFECYCLE")


__all__ = [name for name in globals() if name.endswith("Error") or name == "M13Error"]
