"""M9 discovery orchestration from authorized targets to validated M8 records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from ..security_models import Assessment
from ..pipeline import SecurityPipelineResult, run_security_assessment_bundle_pipeline
from ..security_serialization import (
    canonical_json,
    load_assessment_bundle_json,
    serialize_assessment_bundle,
)
from .adapters import DiscoveryAdapter, SimulatedDiscoveryAdapter
from .models import DiscoveryConfig
from .scope import CollectionScope
from .synthesizer import DiscoveryBundle, synthesize_discovery_bundle


@dataclass(frozen=True, slots=True)
class DiscoveryRun:
    """Discovery output plus the authorized and scanned target sets."""

    bundle: DiscoveryBundle
    authorized_targets: tuple[str, ...]
    scanned_targets: tuple[str, ...]
    adapter: str
    pipeline_result: SecurityPipelineResult | None = None


def run_network_discovery(
    assessment: Assessment,
    scope: CollectionScope,
    targets: Iterable[str],
    *,
    adapter: DiscoveryAdapter | None = None,
    fixture: object | None = None,
    config: DiscoveryConfig | None = None,
) -> DiscoveryRun:
    """Run one authorized discovery operation and synthesize validated records."""
    if not isinstance(assessment, Assessment):
        raise TypeError("assessment must be an Assessment instance")
    if not isinstance(scope, CollectionScope):
        raise TypeError("scope must be a CollectionScope")
    authorized = scope.validate_targets(targets)
    effective_config = config or DiscoveryConfig(scope=scope)
    if fixture is not None:
        selected = SimulatedDiscoveryAdapter(fixture)
    elif adapter is not None:
        selected = adapter
    else:
        raise ValueError("adapter or fixture must be provided")
    artifact = selected.discover(scope, authorized, effective_config)
    bundle = synthesize_discovery_bundle(
        assessment,
        artifact.hosts,
        artifacts=(artifact,),
        provenance_source=artifact.source,
    )
    serialized = serialize_assessment_bundle(
        assessment,
        assets=bundle.assets,
        hosts=bundle.hosts,
        services=bundle.services,
        observations=bundle.observations,
        evidence=bundle.evidence,
    )
    loaded = load_assessment_bundle_json(canonical_json(serialized))
    pipeline_result = run_security_assessment_bundle_pipeline(loaded)
    return DiscoveryRun(
        bundle=bundle,
        authorized_targets=authorized,
        scanned_targets=tuple(host.address for host in artifact.hosts),
        adapter=type(selected).__name__,
        pipeline_result=pipeline_result,
    )


__all__ = ["DiscoveryRun", "run_network_discovery"]
