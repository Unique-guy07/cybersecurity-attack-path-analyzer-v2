"""Small application lifecycle records used by the integration layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping


class _ValueEnum(str, Enum):
    def __str__(self) -> str:
        return self.value


class AssessmentMode(_ValueEnum):
    LEGACY_NETWORK = "legacy_network"
    SECURITY_ASSESSMENT = "security_assessment"


class DataOrigin(_ValueEnum):
    UPLOADED = "uploaded"
    SIMULATED = "simulated"
    LIVE_COLLECTED = "live_collected"


class JobStatus(_ValueEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class AssessmentRecord:
    """In-memory lifecycle metadata; domain records remain in the core."""

    assessment_id: str
    name: str
    assessment_mode: AssessmentMode
    data_origin: DataOrigin
    status: JobStatus = JobStatus.PENDING
    granularity: str | None = None
    scope: tuple[str, ...] = ()
    config: Mapping[str, Any] = field(default_factory=dict)
    error_message: str | None = None
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        self.assessment_mode = AssessmentMode(self.assessment_mode)
        self.data_origin = DataOrigin(self.data_origin)
        self.status = JobStatus(self.status)
        if not isinstance(self.assessment_id, str) or not self.assessment_id.strip():
            raise ValueError("assessment_id must be a non-empty string")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("name must be a non-empty string")
        self.scope = tuple(self.scope)
        self.config = dict(self.config)


__all__ = [
    "AssessmentMode",
    "AssessmentRecord",
    "DataOrigin",
    "JobStatus",
    "utc_now",
]
