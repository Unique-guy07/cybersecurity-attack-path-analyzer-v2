"""Host assessment orchestration."""
from __future__ import annotations
from dataclasses import dataclass
from ..security_models import Assessment
from .models import HostAssessmentConfig
from .adapters import HostAssessmentAdapter, SimulatedSystemAdapter, WindowsSystemAdapter
from .synthesizer import synthesize_host_assessment_bundle
from ..security_serialization import LoadedAssessmentBundle
from ..security_serialization import canonical_json, load_assessment_bundle_json, serialize_assessment_bundle
from ..pipeline import SecurityPipelineResult, run_security_assessment_bundle_pipeline

@dataclass(frozen=True, slots=True)
class HostAssessmentRun:
    bundle: LoadedAssessmentBundle
    adapter: str
    pipeline_result: SecurityPipelineResult | None = None

def run_host_assessment(assessment: Assessment, *, adapter: HostAssessmentAdapter | None = None,
                        fixture: object | None = None, config: HostAssessmentConfig | None = None) -> HostAssessmentRun:
    config = config or HostAssessmentConfig()
    chosen = adapter or (SimulatedSystemAdapter(fixture) if fixture is not None else WindowsSystemAdapter())
    bundle = synthesize_host_assessment_bundle(assessment, chosen.collect(config))
    serialized = serialize_assessment_bundle(
        assessment,
        assets=bundle.assets,
        hosts=bundle.hosts,
        services=bundle.services,
        observations=bundle.observations,
        evidence=bundle.evidence,
    )
    loaded = load_assessment_bundle_json(canonical_json(serialized))
    return HostAssessmentRun(
        loaded,
        type(chosen).__name__,
        run_security_assessment_bundle_pipeline(loaded),
    )

__all__ = ["HostAssessmentRun", "run_host_assessment"]
