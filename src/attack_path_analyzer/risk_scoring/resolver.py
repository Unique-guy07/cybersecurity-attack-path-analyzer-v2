"""Fail-closed resolution helpers for the M13 scoring boundary."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from ..graph_projection import ProjectionGranularity
from .errors import (
    AmbiguousEndpointMappingError,
    AmbiguousSubjectContextError,
    CrossAssessmentMappingError,
    InconsistentEndpointMappingError,
    MissingProjectedGraphNodeError,
    MissingResolvedAssetError,
    MissingServiceHostMappingError,
    UnresolvedEndpointMappingError,
    UnresolvedSubjectAssetError,
)


def _asset_map(assets: Iterable[Any] | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(assets, Mapping):
        return dict(assets)
    return {getattr(a, "record_id", getattr(a, "asset_id", None)): a for a in assets}


def resolve_asset_for_node(projection: Any, node_id: str) -> tuple[str, str, Any]:
    """Resolve a projected graph node to its corresponding asset (Section 2.3.1).

    Returns (node_id, resolved_asset_id, resolved_asset).
    """
    if projection is None or not getattr(projection, "assessment_id", None):
        raise MissingProjectedGraphNodeError(f"projection assessment ID is missing for node {node_id}")
    try:
        asset = projection.get_asset(node_id)
    except KeyError as exc:
        granularity = getattr(projection, "granularity", None)
        raise MissingProjectedGraphNodeError(
            f"Node {node_id} is not in projected graph (granularity={granularity})",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(node_id,),
        ) from exc

    if asset is None:
        raise MissingProjectedGraphNodeError(
            f"Projected node {node_id} resolved to None",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(node_id,),
        )
    if getattr(asset, "assessment_id", None) != projection.assessment_id:
        raise CrossAssessmentMappingError(
            f"Asset {asset.record_id} assessment {getattr(asset, 'assessment_id', None)} "
            f"does not match projection assessment {projection.assessment_id}",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset.record_id, node_id),
        )
    return node_id, getattr(asset, "record_id", node_id), asset


def resolve_original_asset_to_projected_node(
    projection: Any, asset_id: str
) -> tuple[str, str, str, Any]:
    """Map an original asset ID to its projected node and resolved asset (Section 2.3.2).

    Returns (original_asset_id, projected_node_id, resolved_asset_id, resolved_asset).
    """
    if projection is None or not getattr(projection, "assessment_id", None):
        raise MissingResolvedAssetError(f"projection is required to resolve asset {asset_id}")

    asset_by_id = getattr(projection, "asset_by_id", {})
    if asset_id not in asset_by_id:
        raise MissingResolvedAssetError(
            f"Asset {asset_id} is not in projection asset_by_id",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id,),
        )
    asset = asset_by_id[asset_id]
    if getattr(asset, "assessment_id", None) != projection.assessment_id:
        raise CrossAssessmentMappingError(
            f"Asset {asset_id} assessment does not match projection assessment {projection.assessment_id}",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id,),
        )

    granularity = getattr(projection, "granularity", ProjectionGranularity.HOST)

    if granularity == ProjectionGranularity.SERVICE:
        node_id = projection.get_node_id(asset_id)
        if node_id != asset_id:
            raise MissingProjectedGraphNodeError(
                f"Asset {asset_id} projected node ID {node_id} does not match {asset_id} under SERVICE granularity",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(asset_id,),
            )
        try:
            node_asset = projection.get_asset(asset_id)
        except KeyError as exc:
            raise MissingProjectedGraphNodeError(
                f"Asset {asset_id} node missing in projection graph",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(asset_id,),
            ) from exc
        if (
            getattr(node_asset, "record_id", None) != asset_id
            or getattr(node_asset, "assessment_id", None) != projection.assessment_id
        ):
            raise InconsistentEndpointMappingError(
                f"Asset {asset_id} projected asset mismatch under SERVICE granularity",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(asset_id,),
            )
        return asset_id, asset_id, asset_id, node_asset

    # HOST granularity
    if getattr(asset, "asset_type", None) != "service":
        node_id = projection.get_node_id(asset_id)
        if node_id != asset_id:
            raise MissingProjectedGraphNodeError(
                f"Non-service asset {asset_id} projected node ID {node_id} does not match {asset_id}",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(asset_id,),
            )
        try:
            node_asset = projection.get_asset(asset_id)
        except KeyError as exc:
            raise MissingProjectedGraphNodeError(
                f"Non-service asset {asset_id} missing in projection graph",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(asset_id,),
            ) from exc
        if (
            getattr(node_asset, "record_id", None) != asset_id
            or getattr(node_asset, "assessment_id", None) != projection.assessment_id
        ):
            raise InconsistentEndpointMappingError(
                f"Non-service asset {asset_id} projected asset mismatch",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(asset_id,),
            )
        return asset_id, asset_id, asset_id, node_asset

    # Service asset under HOST granularity
    service_by_asset_id = getattr(projection, "service_by_asset_id", {})
    if asset_id not in service_by_asset_id:
        raise MissingServiceHostMappingError(
            f"Service asset {asset_id} has no entry in service_by_asset_id",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id,),
        )
    service = service_by_asset_id[asset_id]
    if getattr(service, "assessment_id", None) != projection.assessment_id:
        raise CrossAssessmentMappingError(
            f"Service {asset_id} assessment does not match projection assessment",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id,),
        )

    host_by_id = getattr(projection, "host_by_id", {})
    if getattr(service, "host_id", None) not in host_by_id:
        raise MissingServiceHostMappingError(
            f"Service {asset_id} references host_id {getattr(service, 'host_id', None)} which is missing in host_by_id",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, str(getattr(service, "host_id", None))),
        )
    host = host_by_id[service.host_id]
    if getattr(host, "assessment_id", None) != projection.assessment_id:
        raise CrossAssessmentMappingError(
            f"Host {host.record_id} assessment does not match projection assessment",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, host.record_id),
        )

    parent_host_asset_id = getattr(host, "asset_id", None)
    if not parent_host_asset_id or parent_host_asset_id not in asset_by_id:
        raise MissingServiceHostMappingError(
            f"Host {host.record_id} asset_id {parent_host_asset_id} missing in asset_by_id",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, str(parent_host_asset_id)),
        )
    parent_host_asset = asset_by_id[parent_host_asset_id]
    if getattr(parent_host_asset, "asset_type", None) != "host":
        raise MissingServiceHostMappingError(
            f"Parent asset {parent_host_asset_id} has asset_type {getattr(parent_host_asset, 'asset_type', None)}, expected 'host'",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, parent_host_asset_id),
        )

    node_id = projection.get_node_id(parent_host_asset_id)
    if node_id != parent_host_asset_id:
        raise MissingProjectedGraphNodeError(
            f"Parent host asset {parent_host_asset_id} projected node ID {node_id} does not match {parent_host_asset_id}",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, parent_host_asset_id),
        )
    try:
        node_asset = projection.get_asset(parent_host_asset_id)
    except KeyError as exc:
        raise MissingProjectedGraphNodeError(
            f"Parent host asset {parent_host_asset_id} missing in projection graph",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, parent_host_asset_id),
        ) from exc

    if (
        getattr(node_asset, "record_id", None) != parent_host_asset_id
        or getattr(node_asset, "assessment_id", None) != projection.assessment_id
    ):
        raise InconsistentEndpointMappingError(
            f"Parent host asset {parent_host_asset_id} mismatch in projection graph",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id, parent_host_asset_id),
        )

    return asset_id, parent_host_asset_id, parent_host_asset_id, parent_host_asset


def resolve_transition_endpoint(
    projection: Any, transition_or_asset_id: Any, role: str
) -> tuple[str, str, str, Any]:
    """Resolve a transition endpoint (Section 2.3.3).

    Returns (original_asset_id, projected_node_id, resolved_asset_id, resolved_asset).
    """
    if role not in {"source", "target"}:
        raise ValueError(f"role must be 'source' or 'target', got {role!r}")
    if projection is None or not getattr(projection, "assessment_id", None):
        raise UnresolvedEndpointMappingError("projection is required to resolve transition endpoint")

    if isinstance(transition_or_asset_id, str):
        asset_id = transition_or_asset_id
    else:
        transition = transition_or_asset_id
        if getattr(transition, "assessment_id", None) != projection.assessment_id:
            raise CrossAssessmentMappingError(
                f"Transition {getattr(transition, 'transition_id', None)} assessment does not match projection",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(getattr(transition, "transition_id", None),),
            )
        asset_id = (
            getattr(transition, "source_asset_id", None)
            if role == "source"
            else getattr(transition, "target_asset_id", None)
        )
        if not asset_id:
            raise UnresolvedEndpointMappingError(
                f"Transition has no {role}_asset_id",
                assessment_id=projection.assessment_id,
                diagnostic_ids=(getattr(transition, "transition_id", None),),
            )

    try:
        return resolve_original_asset_to_projected_node(projection, asset_id)
    except (MissingResolvedAssetError, MissingServiceHostMappingError) as exc:
        raise UnresolvedEndpointMappingError(
            f"Cannot resolve {role} endpoint asset {asset_id}: {exc}",
            assessment_id=projection.assessment_id,
            diagnostic_ids=(asset_id,),
        ) from exc


def resolve_subject_context(
    finding_or_subject_ids: Any,
    assets: Iterable[Any] | Mapping[str, Any],
    hosts: Iterable[Any] | Mapping[str, Any] = (),
    services: Iterable[Any] | Mapping[str, Any] = (),
    context_asset_id: str | None = None,
    projection: Any = None,
) -> tuple[str, Any]:
    """Resolve finding subject context (Section 2.3.4).

    Returns (context_asset_id, resolved_asset).
    """
    if hasattr(finding_or_subject_ids, "subject_asset_ids"):
        subject_ids = tuple(getattr(finding_or_subject_ids, "subject_asset_ids", ()))
        finding = finding_or_subject_ids
    else:
        subject_ids = tuple(finding_or_subject_ids)
        finding = None

    if not subject_ids:
        raise UnresolvedSubjectAssetError("finding has no subject assets")

    by_id = _asset_map(assets)
    if projection is not None:
        proj_assets = getattr(projection, "asset_by_id", {})
        for k, v in proj_assets.items():
            if k not in by_id:
                by_id[k] = v

    if context_asset_id is None:
        if len(subject_ids) == 1:
            sole_subject = subject_ids[0]
            if projection is not None:
                try:
                    _, _, resolved_id, resolved_asset = resolve_original_asset_to_projected_node(
                        projection, sole_subject
                    )
                    return resolved_id, resolved_asset
                except (MissingResolvedAssetError, MissingServiceHostMappingError,
                        MissingProjectedGraphNodeError):
                    pass
            if sole_subject not in by_id:
                raise UnresolvedSubjectAssetError(f"finding subject asset {sole_subject} is unavailable")
            asset = by_id[sole_subject]
            if finding and getattr(asset, "assessment_id", None) != getattr(finding, "assessment_id", None):
                raise CrossAssessmentMappingError("finding subject asset assessment does not match finding")
            return sole_subject, asset
        raise AmbiguousSubjectContextError("finding has multiple subject assets; context is required")

    # Context is explicitly specified
    if context_asset_id in subject_ids:
        target_subject = context_asset_id
        if projection is not None:
            _, _, resolved_id, resolved_asset = resolve_original_asset_to_projected_node(
                projection, target_subject
            )
            return resolved_id, resolved_asset
        if target_subject not in by_id:
            raise UnresolvedSubjectAssetError(f"finding subject asset {target_subject} is unavailable")
        asset = by_id[target_subject]
        if finding and getattr(asset, "assessment_id", None) != getattr(finding, "assessment_id", None):
            raise CrossAssessmentMappingError("finding subject asset assessment does not match finding")
        return target_subject, asset

    # Context may be the resolved host asset in HOST projection
    if projection is not None:
        matching = []
        for sid in subject_ids:
            try:
                _, _, res_id, res_asset = resolve_original_asset_to_projected_node(projection, sid)
                if res_id == context_asset_id:
                    matching.append((res_id, res_asset))
            except (MissingResolvedAssetError, MissingServiceHostMappingError,
                    MissingProjectedGraphNodeError):
                continue
        if len(matching) == 1:
            return matching[0]
        if len(matching) > 1:
            raise AmbiguousSubjectContextError("multiple finding subjects resolve to the same context asset")

    raise UnresolvedSubjectAssetError("context asset is not a finding subject")


def resolve_path_target(projection: Any, asset_id: str) -> tuple[str, str, str, Any]:
    return resolve_original_asset_to_projected_node(projection, asset_id)


__all__ = [
    "resolve_asset_for_node",
    "resolve_original_asset_to_projected_node",
    "resolve_subject_context",
    "resolve_transition_endpoint",
    "resolve_path_target",
]
