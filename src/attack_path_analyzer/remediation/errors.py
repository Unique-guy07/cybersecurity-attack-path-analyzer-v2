"""Deterministic exceptions for the M14 defensive mitigation and remediation layer."""

from __future__ import annotations

from collections.abc import Iterable


class MitigationError(ValueError):
    """Base exception for deterministic M14 validation, conflict, and grouping failures."""

    code = "M14-E-ERROR"

    def __init__(
        self,
        message: str,
        *,
        assessment_id: str | None = None,
        diagnostic_ids: Iterable[str] = (),
    ) -> None:
        super().__init__(message)
        self.message = message
        self.assessment_id = assessment_id
        self.diagnostic_ids = tuple(sorted(set(diagnostic_ids)))


def _error(name: str, code: str) -> type[MitigationError]:
    return type(name, (MitigationError,), {"code": code})


InvalidMitigationTargetError = _error("InvalidMitigationTargetError", "M14-E-INVALID-TARGET")
MitigationConflictError = _error("MitigationConflictError", "M14-E-CONFLICT")
CrossAssessmentMitigationError = _error("CrossAssessmentMitigationError", "M14-E-CROSS-ASSESSMENT")
DuplicateActionError = _error("DuplicateActionError", "M14-E-DUPLICATE-ACTION")
DuplicatePathGroupError = _error("DuplicatePathGroupError", "M14-E-DUPLICATE-PATH-GROUP")
InvalidMitigationScenarioError = _error("InvalidMitigationScenarioError", "M14-E-INVALID-SCENARIO")
UnsupportedMitigationScoreError = _error("UnsupportedMitigationScoreError", "M14-E-UNSUPPORTED-SCORE")


__all__ = [
    "CrossAssessmentMitigationError",
    "DuplicateActionError",
    "DuplicatePathGroupError",
    "InvalidMitigationScenarioError",
    "InvalidMitigationTargetError",
    "MitigationConflictError",
    "MitigationError",
    "UnsupportedMitigationScoreError",
]
