"""Coverage evaluation helpers implementing Sections 7.1, 7.2, and 7.3."""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from .models import CoverageStatus


def _tuple_sorted(items: Iterable[str] | None) -> tuple[str, ...]:
    if not items:
        return ()
    return tuple(sorted(set(str(x) for x in items)))


@dataclass(frozen=True, slots=True)
class CoverageEvaluation:
    status: CoverageStatus
    required_observation_types: tuple[str, ...] = ()
    present_observation_types: tuple[str, ...] = ()
    required_activity_ids: tuple[str, ...] = ()
    collector_completion_proven: bool = False
    stale_observation_ids: tuple[str, ...] = ()
    conflicting_observation_keys: tuple[str, ...] = ()
    missing_required_activity_ids: tuple[str, ...] = ()
    explicit_exclusion_asset_ids: tuple[str, ...] = ()
    unproven_activity_ids: tuple[str, ...] = ()
    source_record_ids: tuple[str, ...] = ()
    explanation: str = ""

    def __post_init__(self) -> None:
        st = self.status if isinstance(self.status, CoverageStatus) else CoverageStatus(self.status)
        object.__setattr__(self, "status", st)
        for name in (
            "required_observation_types",
            "present_observation_types",
            "required_activity_ids",
            "stale_observation_ids",
            "conflicting_observation_keys",
            "missing_required_activity_ids",
            "explicit_exclusion_asset_ids",
            "unproven_activity_ids",
            "source_record_ids",
        ):
            object.__setattr__(self, name, _tuple_sorted(getattr(self, name)))
        if not isinstance(self.collector_completion_proven, bool):
            raise TypeError(
                f"collector_completion_proven must be a strict bool, got {type(self.collector_completion_proven).__name__!r}"
            )


def evaluate_coverage(
    *,
    observations: Iterable[Any] = (),
    required_types: Sequence[str] = (),
    asset_id: str | None = None,
    collector_completion_proven: bool = False,
    required_activity_ids: Sequence[str] = (),
    stale_observation_ids: Sequence[str] = (),
    conflicting_observation_keys: Sequence[str] = (),
    explicit_exclusion_asset_ids: Sequence[str] = (),
    has_positive_risk_findings: bool = False,
    **kwargs,
) -> CoverageEvaluation:
    """Evaluate coverage state for an asset according to Sections 7.2 and 7.3.

    ``collector_completion_proven`` must be a strict :class:`bool`.  Passing any
    truthy non-bool value (e.g. ``1``, ``"true"``, a non-empty dict) is a caller
    error and raises :class:`TypeError` so that mis-typed inputs are caught
    immediately rather than silently promoting coverage status.
    """
    if not isinstance(collector_completion_proven, bool):
        raise TypeError(
            f"collector_completion_proven must be a strict bool, got "
            f"{type(collector_completion_proven).__name__!r}"
        )
    rel_obs = [
        o
        for o in observations
        if asset_id is None or getattr(o, "asset_id", None) == asset_id
    ]

    observed_types = {getattr(o, "observation_type", "") for o in rel_obs if getattr(o, "observation_type", "")}
    req_types = set(required_types or ())

    missing_types = req_types - observed_types
    stale_ids = set(stale_observation_ids or ())
    conf_keys = set(conflicting_observation_keys or ())
    excl_assets = set(explicit_exclusion_asset_ids or ())

    src_ids = [getattr(o, "observation_id", getattr(o, "record_id", str(o))) for o in rel_obs]

    # Precedence Rules (§7.2, §7.3)
    if not rel_obs and not collector_completion_proven:
        status = CoverageStatus.UNASSESSED
        explanation = "no observations or activities recorded for asset"
    elif not collector_completion_proven:
        # M8-M12 default: presence of observations without explicit completion proof
        status = CoverageStatus.ASSESSMENT_INCOMPLETE
        explanation = "observations present but collector completion is unproven"
    else:
        # Collector completion is explicitly proven
        if missing_types or stale_ids or conf_keys:
            status = CoverageStatus.ASSESSMENT_INCOMPLETE
            explanation = "collector completion proven but required observation types missing, stale, or conflicting"
        elif has_positive_risk_findings:
            status = CoverageStatus.ASSESSED_WITH_RISK
            explanation = "complete coverage proven with verified/potential risk findings"
        else:
            status = CoverageStatus.ASSESSED_CLEAN
            explanation = "complete coverage proven with no risk findings"

    return CoverageEvaluation(
        status=status,
        required_observation_types=_tuple_sorted(req_types),
        present_observation_types=_tuple_sorted(observed_types),
        required_activity_ids=_tuple_sorted(required_activity_ids),
        collector_completion_proven=collector_completion_proven,
        stale_observation_ids=_tuple_sorted(stale_ids),
        conflicting_observation_keys=_tuple_sorted(conf_keys),
        missing_required_activity_ids=_tuple_sorted(missing_types),
        explicit_exclusion_asset_ids=_tuple_sorted(excl_assets),
        unproven_activity_ids=_tuple_sorted(required_activity_ids) if not collector_completion_proven else (),
        source_record_ids=_tuple_sorted(src_ids),
        explanation=explanation,
    )


__all__ = ["CoverageEvaluation", "evaluate_coverage"]
