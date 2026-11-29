"""Coverage evaluation helpers implementing Sections 7.1, 7.2, and 7.3."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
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


def _observation_matches_asset(
    observation: Any,
    asset_id: str,
    *,
    service: Any | None = None,
    host_asset_id: str | None = None,
) -> bool:
    obs_asset_id = getattr(observation, "asset_id", None)
    if obs_asset_id == asset_id:
        return True
    if service is None or host_asset_id is None or obs_asset_id != host_asset_id:
        return False

    typ = getattr(observation, "observation_type", None)
    val = getattr(observation, "observed_value", None)
    if not isinstance(val, Mapping):
        return False

    svc_port = getattr(service, "port_number", None)
    svc_proto = getattr(service, "protocol", None)
    svc_name = getattr(service, "service_name", None)
    obs_port = val.get("port")
    if isinstance(obs_port, bool) or obs_port != svc_port:
        return False

    if typ in {"port_state", "port_discovery"}:
        return val.get("protocol") == svc_proto
    if typ == "service_endpoint":
        obs_proto = val.get("protocol")
        obs_name = val.get("service_name")
        if obs_proto is not None and obs_proto != svc_proto:
            return False
        if obs_name is not None and obs_name != svc_name:
            return False
        return True
    return False


def select_asset_observations(
    observations: Iterable[Any],
    *,
    asset_id: str | None = None,
    service: Any | None = None,
    host_asset_id: str | None = None,
) -> tuple[Any, ...]:
    """Select deduplicated observations relevant to an asset or discovered service."""
    selected: list[Any] = []
    seen_keys: set[Any] = set()
    for obs in observations:
        if asset_id is not None and not _observation_matches_asset(
            obs,
            asset_id,
            service=service,
            host_asset_id=host_asset_id,
        ):
            continue
        obs_id = getattr(obs, "observation_id", getattr(obs, "record_id", None))
        dedup_key = ("id", obs_id) if obs_id is not None else ("obj", id(obs))
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        selected.append(obs)
    return tuple(selected)


def evidence_proves_collector_completion(evidence: Any) -> bool:
    """Return True only when an Evidence excerpt carries explicit completion proof."""
    excerpt = getattr(evidence, "excerpt", None)
    if not isinstance(excerpt, str) or not excerpt.strip().startswith("{"):
        return False
    try:
        payload = json.loads(excerpt)
    except (ValueError, TypeError):
        return False
    if not isinstance(payload, Mapping):
        return False
    if payload.get("collector_completion_proven") is not True:
        return False
    exit_status = payload.get("exit_status")
    return exit_status in (None, "success")


def resolve_observations_completion_proven(
    observations: Sequence[Any],
    evidence_by_id: Mapping[str, Any],
) -> bool:
    """Return True iff observations exist and every one links to completion-proven Evidence."""
    if not observations:
        return False
    for obs in observations:
        eids = getattr(obs, "evidence_ids", ())
        if not eids:
            return False
        if not any(
            eid in evidence_by_id and evidence_proves_collector_completion(evidence_by_id[eid])
            for eid in eids
        ):
            return False
    return True


def evaluate_coverage(
    *,
    observations: Iterable[Any] = (),
    required_types: Sequence[str] = (),
    asset_id: str | None = None,
    collector_completion_proven: bool = False,
    required_activity_ids: Sequence[str] = (),
    missing_required_activity_ids: Sequence[str] = (),
    stale_observation_ids: Sequence[str] = (),
    conflicting_observation_keys: Sequence[str] = (),
    explicit_exclusion_asset_ids: Sequence[str] = (),
    has_positive_risk_findings: bool = False,
    service: Any | None = None,
    host_asset_id: str | None = None,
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
    rel_obs = select_asset_observations(
        observations,
        asset_id=asset_id,
        service=service,
        host_asset_id=host_asset_id,
    )

    observed_types = {getattr(o, "observation_type", "") for o in rel_obs if getattr(o, "observation_type", "")}
    req_types = set(required_types or ())

    missing_types = req_types - observed_types
    missing_activities = missing_types | set(missing_required_activity_ids or ())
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
        if missing_activities or stale_ids or conf_keys:
            status = CoverageStatus.ASSESSMENT_INCOMPLETE
            explanation = "collector completion proven but required observation types or activities missing, stale, or conflicting"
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
        missing_required_activity_ids=_tuple_sorted(missing_activities),
        explicit_exclusion_asset_ids=_tuple_sorted(excl_assets),
        unproven_activity_ids=_tuple_sorted(required_activity_ids) if not collector_completion_proven else (),
        source_record_ids=_tuple_sorted(src_ids),
        explanation=explanation,
    )


__all__ = [
    "CoverageEvaluation",
    "evaluate_coverage",
    "evidence_proves_collector_completion",
    "resolve_observations_completion_proven",
    "select_asset_observations",
]
