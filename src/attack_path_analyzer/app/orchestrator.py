"""M15.1 dual-mode application orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Mapping, Sequence
from uuid import uuid4
import ipaddress

from ..attack_transitions import (
    AssessmentEntryPoint,
    ModeledScenarioTransition,
    run_attack_transition_builder,
)
from ..discovery import (
    CollectionScope,
    DiscoveryConfig,
    NmapDiscoveryAdapter,
    SimulatedDiscoveryAdapter,
    SocketDiscoveryAdapter,
    parse_nmap_xml,
    run_network_discovery,
    synthesize_discovery_bundle,
)
from ..discovery.models import RawScanArtifact
from ..graph_projection import ProjectionGranularity
from ..host_assessment import (
    HostAssessmentConfig,
    WindowsSystemAdapter,
    run_host_assessment,
)
from ..loader import LoadedNetwork, load_network_from_dict, load_network_from_json
from ..pipeline import AnalysisConfiguration, SecurityPipelineResult, run_analysis_pipeline, run_security_assessment_bundle_pipeline
from ..remediation import recommend_remediations
from ..reporting import AnalysisReport
from ..risk_scoring import RiskScoringPolicy
from ..security_models import Assessment
from ..security_serialization import LoadedAssessmentBundle, deserialize_entity, load_assessment_bundle, load_assessment_bundle_json
from ..vulnerability import VulnerabilityConfig, run_vulnerability_correlation
from .bundle_merger import BundleMerger
from .models import AssessmentMode, AssessmentRecord, DataOrigin, JobStatus, utc_now
from .risk_runner import RiskScoringResult, RiskScoringRunner


class OrchestrationError(RuntimeError):
    """Base error for application workflow failures."""


class LiveCollectionDisabledError(PermissionError, OrchestrationError):
    """Raised before any live adapter can be constructed or executed."""


@dataclass(frozen=True, slots=True)
class OrchestrationResult:
    assessment: AssessmentRecord
    legacy_network: LoadedNetwork | None = None
    bundle: LoadedAssessmentBundle | None = None
    security_pipeline: SecurityPipelineResult | None = None
    transition_result: Any | None = None
    risk_result: RiskScoringResult | None = None
    recommendations: tuple[Any, ...] = ()
    report: AnalysisReport | None = None
    warnings: tuple[str, ...] = ()
    scenario_context: Mapping[str, Any] | None = None
    entry_point_ids: tuple[str, ...] | None = None
    target_ids: tuple[str, ...] | None = None

    @property
    def mode(self) -> AssessmentMode:
        return self.assessment.assessment_mode


def _as_enum(value: object, enum_type: type[Any], name: str) -> Any:
    try:
        return enum_type(value)
    except (TypeError, ValueError) as exc:
        raise OrchestrationError(f"invalid {name}: {value!r}") from exc


def _coerce_assessment(value: object, payload: Mapping[str, Any] | None = None) -> Assessment:
    if isinstance(value, Assessment):
        return value
    if isinstance(value, Mapping):
        try:
            return deserialize_entity(dict(value), Assessment)
        except Exception as exc:
            raise OrchestrationError(f"invalid assessment record: {exc}") from exc
    data = payload or {}
    assessment_id = data.get("assessment_id") or data.get("id") or str(uuid4())
    name = data.get("name") or "Security Assessment"
    raw_scope = data.get("authorization_scope")
    if raw_scope:
        scope = tuple(raw_scope)
    else:
        fallback_scope = data.get("scope")
        if isinstance(fallback_scope, Mapping):
            scope = tuple(fallback_scope.get("included_networks", fallback_scope.get("included", ())))
        else:
            scope = tuple(fallback_scope or ())
    return Assessment(
        record_id=str(assessment_id), name=str(name), authorization_scope=tuple(str(x) for x in scope),
        operator=str(data.get("operator", "m15.1")), created_at=data.get("created_at", utc_now()),
        config=dict(data.get("config", {})),
    )


def _coerce_scope(value: object) -> CollectionScope:
    if isinstance(value, CollectionScope):
        return value
    if not isinstance(value, Mapping):
        raise OrchestrationError("collection scope is required for discovery inputs")
    included = value.get("included_networks", value.get("included", ()))
    excluded = value.get("excluded_networks", value.get("excluded", ()))
    try:
        include_networks = tuple(ipaddress.ip_network(str(item), strict=False) for item in included)
        exclude_networks = tuple(ipaddress.ip_network(str(item), strict=False) for item in excluded)
        return CollectionScope(include_networks, exclude_networks)
    except (TypeError, ValueError) as exc:
        raise OrchestrationError(f"invalid collection scope: {exc}") from exc


def _coerce_config(value: object, default: AnalysisConfiguration | None = None) -> AnalysisConfiguration:
    if value is None:
        return default or AnalysisConfiguration()
    if isinstance(value, AnalysisConfiguration):
        return value
    if isinstance(value, Mapping):
        return AnalysisConfiguration(
            max_paths=value.get("max_paths", 100), max_depth=value.get("max_depth"),
            title=value.get("title"), context=frozenset(value["context"]) if value.get("context") is not None else None,
        )
    raise TypeError("config must be an AnalysisConfiguration or mapping")


def _json_input(value: object) -> object:
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, Path):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("{"):
            return json.loads(stripped)
    return value


def _coerce_granularity(value: object) -> ProjectionGranularity:
    if isinstance(value, ProjectionGranularity):
        return value
    return ProjectionGranularity(str(value or "host").lower())


def _coerce_entry_points(values: Sequence[Any]) -> tuple[AssessmentEntryPoint, ...]:
    result: list[AssessmentEntryPoint] = []
    for item in values:
        if isinstance(item, AssessmentEntryPoint):
            result.append(item)
        elif isinstance(item, Mapping):
            result.append(AssessmentEntryPoint(**dict(item)))
        else:
            raise TypeError("entry_points must contain AssessmentEntryPoint records or mappings")
    return tuple(result)


def _coerce_scenarios(values: Sequence[Any]) -> tuple[ModeledScenarioTransition, ...]:
    result: list[ModeledScenarioTransition] = []
    for item in values:
        if isinstance(item, ModeledScenarioTransition):
            result.append(item)
        elif isinstance(item, Mapping):
            result.append(ModeledScenarioTransition(**dict(item)))
        else:
            raise TypeError("modeled_scenarios must contain ModeledScenarioTransition records or mappings")
    return tuple(result)


class AssessmentOrchestrator:
    """Route M1--M7 and M8--M14 inputs through separate workflows."""

    def __init__(
        self,
        *,
        enable_live_collection: bool = False,
        bundle_merger: BundleMerger | None = None,
        risk_runner: RiskScoringRunner | None = None,
    ) -> None:
        self.enable_live_collection = bool(enable_live_collection)
        self.bundle_merger = bundle_merger or BundleMerger()
        self.risk_runner = risk_runner or RiskScoringRunner()

    def run(
        self,
        assessment_mode: AssessmentMode | str,
        input_data: object = None,
        *,
        data_origin: DataOrigin | str = DataOrigin.UPLOADED,
        **options: Any,
    ) -> OrchestrationResult:
        mode = _as_enum(assessment_mode, AssessmentMode, "assessment_mode")
        if mode is AssessmentMode.LEGACY_NETWORK:
            return self.run_legacy_network(input_data, data_origin=data_origin, **options)
        return self.run_security_assessment(input_data, data_origin=data_origin, **options)

    execute = run
    run_legacy = lambda self, input_data, **kwargs: self.run_legacy_network(input_data, **kwargs)
    run_security = lambda self, input_data=None, **kwargs: self.run_security_assessment(input_data, **kwargs)

    def _start_record(
        self, *, assessment_id: str, name: str, mode: AssessmentMode, origin: DataOrigin,
        granularity: str | None = None, scope: Sequence[str] = (), config: Mapping[str, Any] | None = None,
    ) -> AssessmentRecord:
        now = utc_now()
        record = AssessmentRecord(
            assessment_id=assessment_id, name=name, assessment_mode=mode, data_origin=origin,
            status=JobStatus.RUNNING, granularity=granularity, scope=tuple(scope), config=dict(config or {}),
            created_at=now, updated_at=now,
        )
        return record

    def _finish(self, record: AssessmentRecord, status: JobStatus, error: str | None = None) -> None:
        record.status = status
        record.error_message = error
        record.updated_at = utc_now()

    def run_legacy_network(
        self,
        input_data: object,
        *,
        data_origin: DataOrigin | str = DataOrigin.UPLOADED,
        context: frozenset[str] | set[str] | None = None,
        config: AnalysisConfiguration | Mapping[str, Any] | None = None,
        assessment_id: str | None = None,
    ) -> OrchestrationResult:
        origin = _as_enum(data_origin, DataOrigin, "data_origin")
        try:
            if isinstance(input_data, LoadedNetwork):
                loaded = input_data
            elif isinstance(input_data, Mapping):
                loaded = load_network_from_dict(dict(input_data))
            elif isinstance(input_data, (str, Path)):
                loaded = load_network_from_json(input_data)
            else:
                raise TypeError("legacy_network input must be a LoadedNetwork, mapping, or JSON path/text")
            name = str(loaded.metadata.get("title", "Legacy Network Assessment"))
            record = self._start_record(
                assessment_id=assessment_id or str(uuid4()), name=name,
                mode=AssessmentMode.LEGACY_NETWORK, origin=origin,
                config={"max_paths": _coerce_config(config).max_paths, "max_depth": _coerce_config(config).max_depth},
            )
            analysis_config = _coerce_config(config, AnalysisConfiguration(context=loaded.context))
            report = run_analysis_pipeline(
                loaded.graph, scenario=loaded.scenario, config=analysis_config,
                metadata=loaded.metadata, context=context,
            )
            self._finish(record, JobStatus.COMPLETED)
            return OrchestrationResult(record, legacy_network=loaded, report=report)
        except Exception as exc:
            if "record" in locals():
                self._finish(record, JobStatus.FAILED, str(exc))
            raise

    def _security_bundle_from_options(
        self, assessment: Assessment, payload: Mapping[str, Any], *, origin: DataOrigin,
    ) -> LoadedAssessmentBundle:
        parts: list[object] = []
        bundle_input = payload.get("bundle_json", payload.get("bundle"))
        if bundle_input is not None:
            parsed = _json_input(bundle_input)
            if isinstance(parsed, LoadedAssessmentBundle):
                parts.append(parsed)
            elif isinstance(parsed, Mapping):
                parts.append(load_assessment_bundle(dict(parsed)))
            elif isinstance(parsed, str):
                parts.append(load_assessment_bundle_json(parsed))
            else:
                raise TypeError("bundle_json must be a canonical bundle mapping or JSON string")

        discovery_bundle = payload.get("discovery_bundle")
        if discovery_bundle is not None:
            parts.append(discovery_bundle)
        host_bundle = payload.get("host_bundle")
        if host_bundle is not None:
            parts.append(host_bundle)

        collection_source = payload.get("nmap_xml")
        if collection_source is None:
            collection_source = payload.get("discovery_fixture", payload.get("simulated_fixture"))
        live = payload.get("live_collection", False)
        if live:
            if not self.enable_live_collection:
                raise LiveCollectionDisabledError("live collection is disabled by server configuration")
            if isinstance(live, Mapping) and live.get("discovery", True):
                adapter_name = str(live.get("adapter", "nmap")).lower()
                adapter = NmapDiscoveryAdapter() if adapter_name == "nmap" else SocketDiscoveryAdapter()
                collection_source = None
            else:
                adapter = None
        else:
            adapter = SimulatedDiscoveryAdapter(collection_source) if collection_source is not None else None

        if collection_source is not None or live:
            scope = _coerce_scope(payload.get("scope", payload.get("collection_scope")))
            source_config = payload.get("discovery_config", {})
            if isinstance(source_config, DiscoveryConfig):
                discovery_config = source_config
            else:
                discovery_config = DiscoveryConfig(scope=scope, **dict(source_config or {}))
            targets = tuple(str(item) for item in payload.get("targets", ()))
            if collection_source is not None and payload.get("nmap_xml") is not None:
                parsed_artifact = parse_nmap_xml(collection_source, discovery_config)
                if not targets:
                    targets = tuple(address for host in parsed_artifact.hosts for address in host.addresses)
                authorized = scope.validate_targets(targets)
                allowed = set(authorized)
                artifact = RawScanArtifact(
                    parsed_artifact.raw_xml,
                    tuple(host for host in parsed_artifact.hosts if any(address in allowed for address in host.addresses)),
                    source=origin.value,
                )
                parts.append(synthesize_discovery_bundle(
                    assessment, artifact.hosts, artifacts=(artifact,), provenance_source=origin.value,
                ))
            else:
                if not targets:
                    raise OrchestrationError("discovery targets are required for simulated or live collection")
                run = run_network_discovery(
                    assessment, scope, targets, adapter=adapter, fixture=collection_source,
                    config=discovery_config,
                )
                parts.append(run.bundle)

        host_fixture = payload.get("host_fixture")
        host_live = isinstance(live, Mapping) and bool(live.get("host", False))
        if host_fixture is not None or host_live:
            if host_live and not self.enable_live_collection:
                raise LiveCollectionDisabledError("live collection is disabled by server configuration")
            host_config_value = payload.get("host_assessment_config")
            host_config = host_config_value if isinstance(host_config_value, HostAssessmentConfig) else HostAssessmentConfig(**dict(host_config_value or {}))
            host_run = run_host_assessment(
                assessment,
                adapter=WindowsSystemAdapter() if host_live else None,
                fixture=None if host_live else host_fixture,
                config=host_config,
            )
            parts.append(host_run.bundle)

        if not parts:
            raise OrchestrationError("security_assessment requires a bundle or an assessment output source")
        if any(getattr(item, "assessment", None) is not None and item.assessment.record_id != assessment.record_id for item in parts):
            raise OrchestrationError("security inputs do not match the requested assessment")
        return self.bundle_merger.merge(*parts)

    def run_security_assessment(
        self,
        input_data: object,
        *,
        data_origin: DataOrigin | str = DataOrigin.UPLOADED,
        assessment: Assessment | Mapping[str, Any] | None = None,
        config: AnalysisConfiguration | Mapping[str, Any] | None = None,
        granularity: ProjectionGranularity | str = ProjectionGranularity.HOST,
        risk_policy: RiskScoringPolicy | None = None,
        business_impact: Sequence[Any] = (),
        run_vulnerability: bool = True,
        run_remediation: bool = True,
        assessment_id: str | None = None,
        **options: Any,
    ) -> OrchestrationResult:
        origin = _as_enum(data_origin, DataOrigin, "data_origin")
        payload: dict[str, Any]
        if isinstance(input_data, Mapping):
            payload = dict(input_data)
        elif input_data is None:
            payload = {}
        else:
            payload = {"bundle_json": input_data}
        payload.update(options)
        if payload.get("live_collection") and not self.enable_live_collection:
            raise LiveCollectionDisabledError("live collection is disabled by server configuration")
        if DataOrigin(data_origin) is DataOrigin.UPLOADED:
            if payload.get("live_collection"):
                data_origin = DataOrigin.LIVE_COLLECTED
            elif any(payload.get(key) is not None for key in ("simulated_fixture", "discovery_fixture", "host_fixture")) and payload.get("nmap_xml") is None:
                data_origin = DataOrigin.SIMULATED
        origin = _as_enum(data_origin, DataOrigin, "data_origin")
        seed = assessment or payload.get("assessment")
        if isinstance(seed, Mapping) and "assessment" in seed and "records" in seed:
            seed = seed["assessment"]
        if seed is None and payload.get("bundle_json") is not None:
            parsed = _json_input(payload["bundle_json"])
            if isinstance(parsed, Mapping) and "assessment" in parsed:
                seed = parsed["assessment"]
        asm = _coerce_assessment(seed, payload)
        if assessment_id is not None and assessment_id != asm.record_id:
            raise OrchestrationError("assessment_id does not match the security assessment record")
        active_granularity = _coerce_granularity(granularity)
        analysis_config = _coerce_config(config)
        record: AssessmentRecord | None = None
        try:
            record = self._start_record(
                assessment_id=assessment_id or asm.record_id, name=asm.name,
                mode=AssessmentMode.SECURITY_ASSESSMENT, origin=origin,
                granularity=active_granularity.value,
                scope=asm.authorization_scope,
                config={"max_paths": analysis_config.max_paths, "max_depth": analysis_config.max_depth},
            )
            bundle = self._security_bundle_from_options(asm, payload, origin=origin)
            if run_vulnerability:
                vuln_config_value = payload.get("vulnerability_config")
                vuln_config = vuln_config_value if isinstance(vuln_config_value, VulnerabilityConfig) else VulnerabilityConfig(**dict(vuln_config_value or {}))
                bundle = run_vulnerability_correlation(bundle, config=vuln_config)
            scenario_context = payload.get("scenario_context") or None
            entry_points = _coerce_entry_points(tuple(payload.get("entry_points", ())))
            transition_result = run_attack_transition_builder(
                bundle,
                entry_points=entry_points,
                modeled_scenarios=_coerce_scenarios(tuple(payload.get("modeled_scenarios", ()))),
                scenario_context=scenario_context,
                granularity=active_granularity,
                config=analysis_config,
                allow_host_self_loops=bool(payload.get("allow_host_self_loops", False)),
                include_rejected=bool(payload.get("include_rejected", False)),
                entry_point_ids=payload.get("entry_point_ids"), target_ids=payload.get("target_ids"),
            )
            bundle = transition_result.bundle
            pipeline = run_security_assessment_bundle_pipeline(
                bundle, config=analysis_config, granularity=active_granularity,
                include_rejected=bool(payload.get("include_rejected", False)),
                allow_host_self_loops=bool(payload.get("allow_host_self_loops", False)),
            )
            runner = self.risk_runner if risk_policy is None else RiskScoringRunner(risk_policy)
            risk_result = runner.run(bundle, transition_result.projection, transition_result.paths, business_impact=business_impact)
            resolved_entry_ids: tuple[str, ...] | None = None
            if payload.get("entry_point_ids") is not None:
                resolved_entry_ids = tuple(payload.get("entry_point_ids"))
            elif entry_points:
                ep_nodes = {
                    nid
                    for ep in entry_points
                    for nid in [transition_result.projection.get_node_id(ep.asset_id)]
                    if nid is not None and transition_result.projection.graph.has_node(nid)
                }
                for nid in transition_result.projection.graph.node_ids():
                    if transition_result.projection.graph.get_node(nid).is_entry_point:
                        ep_nodes.add(nid)
                if ep_nodes:
                    resolved_entry_ids = tuple(sorted(ep_nodes))
            resolved_target_ids = tuple(payload["target_ids"]) if payload.get("target_ids") is not None else None
            recommendations: tuple[Any, ...] = ()
            if run_remediation:
                recommendations = recommend_remediations(
                    bundle=bundle, projection=transition_result.projection,
                    baseline_paths=transition_result.paths,
                    baseline_finding_scores=risk_result.finding_scores,
                    baseline_transition_scores=risk_result.transition_scores,
                    baseline_path_scores=risk_result.path_scores,
                    entry_point_ids=resolved_entry_ids,
                    target_ids=resolved_target_ids,
                    policy=runner.policy, as_of=runner.as_of,
                    max_paths=analysis_config.max_paths, max_depth=analysis_config.max_depth,
                    baseline_context=scenario_context,
                )
            self._finish(record, JobStatus.COMPLETED)
            warnings = tuple(pipeline.report.report_warnings) if pipeline.report else ()
            return OrchestrationResult(
                record, bundle=bundle, security_pipeline=pipeline,
                transition_result=transition_result, risk_result=risk_result,
                recommendations=tuple(recommendations), report=pipeline.report,
                warnings=warnings,
                scenario_context=dict(scenario_context) if isinstance(scenario_context, Mapping) else None,
                entry_point_ids=resolved_entry_ids,
                target_ids=resolved_target_ids,
            )
        except Exception as exc:
            if record is not None:
                self._finish(record, JobStatus.FAILED, str(exc))
            raise


__all__ = [
    "AssessmentOrchestrator",
    "LiveCollectionDisabledError",
    "OrchestrationError",
    "OrchestrationResult",
]
