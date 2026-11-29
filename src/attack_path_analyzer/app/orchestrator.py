"""M15.1 dual-mode application orchestration."""

from __future__ import annotations

from dataclasses import dataclass, replace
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
from ..attack_transitions.models import generate_deterministic_transition_uuid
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
from ..security_models import Assessment, ConfidenceLevel
from ..security_serialization import LoadedAssessmentBundle, deserialize_entity, load_assessment_bundle, load_assessment_bundle_json
from ..vulnerability import (
    VulnerabilityConfig,
    resolve_vulnerability_source_status,
    run_vulnerability_correlation,
)
from .bundle_merger import BundleMerger
from .models import AssessmentMode, AssessmentRecord, DataOrigin, JobStatus, utc_now
from .risk_runner import RiskScoringResult, RiskScoringRunner


class OrchestrationError(RuntimeError):
    """Base error for application workflow failures."""


class HostResolutionError(OrchestrationError):
    """Raised when operator-selected entry points, targets, or reachability hosts cannot be resolved."""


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


def _build_host_lookup(bundle: LoadedAssessmentBundle) -> dict[str, str]:
    """Map host IPs, hostnames, display names, and asset IDs to host asset_id."""
    lookup: dict[str, str] = {}
    asset_by_id = {a.record_id: a for a in bundle.assets}
    host_asset_ids = {h.asset_id for h in bundle.hosts}
    for host in bundle.hosts:
        lookup[host.asset_id.lower()] = host.asset_id
        if host.hostname:
            lookup[host.hostname.strip().lower()] = host.asset_id
        asset = asset_by_id.get(host.asset_id)
        if asset and asset.display_name:
            lookup[asset.display_name.strip().lower()] = host.asset_id
    for obs in bundle.observations:
        if obs.asset_id not in host_asset_ids or not isinstance(obs.observed_value, Mapping):
            continue
        if obs.observation_type == "network_interface":
            for addr in obs.observed_value.get("ipv4_addresses", ()):
                if isinstance(addr, str) and addr.strip():
                    lookup[addr.strip().lower()] = obs.asset_id
        elif obs.observation_type in ("host_reachability", "port_state"):
            addr = obs.observed_value.get("address")
            if isinstance(addr, str) and addr.strip():
                lookup[addr.strip().lower()] = obs.asset_id
    return lookup


def _resolve_host_selector(selector: str, lookup: Mapping[str, str], role: str) -> str:
    key = str(selector or "").strip().lower()
    if not key:
        raise HostResolutionError(f"{role} host selector must not be empty")
    matched = lookup.get(key)
    if matched is None:
        raise HostResolutionError(
            f"Selected {role} host '{selector}' does not match any host in the discovered assessment"
        )
    return matched


def _resolve_host_selectors_and_reachability(
    bundle: LoadedAssessmentBundle,
    payload: Mapping[str, Any],
    granularity: ProjectionGranularity,
) -> tuple[
    LoadedAssessmentBundle,
    tuple[AssessmentEntryPoint, ...],
    tuple[ModeledScenarioTransition, ...],
    tuple[str, ...] | None,
]:
    """Resolve host-level entry points, protected targets, and modeled reachability."""
    entry_point_hosts = tuple(str(x) for x in payload.get("entry_point_hosts", ()) or ())
    protected_target_hosts = tuple(str(x) for x in payload.get("protected_target_hosts", ()) or ())
    raw_reachability = tuple(payload.get("modeled_reachability", ()) or ())

    base_entry_points = _coerce_entry_points(tuple(payload.get("entry_points", ())))
    base_scenarios = _coerce_scenarios(tuple(payload.get("modeled_scenarios", ())))
    raw_target_ids = payload.get("target_ids")
    base_target_ids = tuple(str(x) for x in raw_target_ids) if raw_target_ids is not None else ()

    if not entry_point_hosts and not protected_target_hosts and not raw_reachability:
        return (
            bundle,
            base_entry_points,
            base_scenarios,
            base_target_ids if raw_target_ids is not None else None,
        )

    lookup = _build_host_lookup(bundle)
    resolved_ep_asset_ids: list[str] = []
    new_entry_points: list[AssessmentEntryPoint] = list(base_entry_points)
    existing_ep_assets = {ep.asset_id for ep in new_entry_points}

    for selector in entry_point_hosts:
        asset_id = _resolve_host_selector(selector, lookup, "entry point")
        resolved_ep_asset_ids.append(asset_id)
        if asset_id not in existing_ep_assets:
            ep_id = generate_deterministic_transition_uuid(
                assessment_id=bundle.assessment.record_id,
                category="entry_point",
                source_asset_id=asset_id,
                target_asset_id=asset_id,
                finding_id=selector.strip(),
            )
            new_entry_points.append(
                AssessmentEntryPoint(
                    entry_point_id=ep_id,
                    assessment_id=bundle.assessment.record_id,
                    asset_id=asset_id,
                    label=f"Entry point: {selector.strip()}",
                )
            )
            existing_ep_assets.add(asset_id)

    resolved_target_host_assets: list[str] = []
    for selector in protected_target_hosts:
        asset_id = _resolve_host_selector(selector, lookup, "protected target")
        if asset_id not in resolved_target_host_assets:
            resolved_target_host_assets.append(asset_id)

    new_scenarios: list[ModeledScenarioTransition] = list(base_scenarios)
    for item in raw_reachability:
        if not isinstance(item, Mapping):
            raise HostResolutionError("modeled_reachability entries must be objects")
        src_sel = str(item.get("source_host", "")).strip()
        tgt_sel = str(item.get("target_host", "")).strip()
        src_asset_id = _resolve_host_selector(src_sel, lookup, "modeled reachability source")
        tgt_asset_id = _resolve_host_selector(tgt_sel, lookup, "modeled reachability target")
        if src_asset_id == tgt_asset_id:
            raise HostResolutionError(
                f"Modeled reachability source '{src_sel}' and target '{tgt_sel}' resolve to the same host"
            )
        label = str(item.get("label") or "").strip() or f"Modeled reachability: {src_sel} -> {tgt_sel}"
        condition = str(item["condition"]).strip() if item.get("condition") else None
        weakness = str(item["weakness"]).strip() if item.get("weakness") else None
        new_scenarios.append(
            ModeledScenarioTransition(
                source_asset_id=src_asset_id,
                target_asset_id=tgt_asset_id,
                label=label,
                condition=condition,
                weakness=weakness,
                confidence=ConfidenceLevel.LOW,
            )
        )

    ep_tag_set = set(resolved_ep_asset_ids)
    tgt_tag_set = set(resolved_target_host_assets)
    updated_assets = tuple(
        replace(
            asset,
            tags=tuple(
                sorted(
                    set(asset.tags)
                    | ({"entry_point"} if asset.record_id in ep_tag_set else set())
                    | ({"protected_target"} if asset.record_id in tgt_tag_set else set())
                )
            ),
        )
        if asset.record_id in ep_tag_set or asset.record_id in tgt_tag_set
        else asset
        for asset in bundle.assets
    )
    updated_bundle = LoadedAssessmentBundle(
        assessment=bundle.assessment,
        assets=updated_assets,
        hosts=bundle.hosts,
        services=bundle.services,
        observations=bundle.observations,
        evidence=bundle.evidence,
        findings=bundle.findings,
        transitions=bundle.transitions,
        serialization_schema_version=bundle.serialization_schema_version,
        input_schema_version=bundle.input_schema_version,
        domain_schema_version=bundle.domain_schema_version,
        report_schema_version=bundle.report_schema_version,
    )

    combined_target_ids: list[str] = list(base_target_ids)
    for aid in resolved_target_host_assets:
        if aid not in combined_target_ids:
            combined_target_ids.append(aid)
    if granularity == ProjectionGranularity.SERVICE and resolved_target_host_assets:
        host_by_asset = {h.asset_id: h.record_id for h in bundle.hosts}
        target_host_record_ids = {host_by_asset[aid] for aid in resolved_target_host_assets if aid in host_by_asset}
        for svc in bundle.services:
            if svc.host_id in target_host_record_ids and svc.asset_id not in combined_target_ids:
                combined_target_ids.append(svc.asset_id)

    final_target_ids = tuple(combined_target_ids) if (raw_target_ids is not None or resolved_target_host_assets) else None
    return updated_bundle, tuple(new_entry_points), tuple(new_scenarios), final_target_ids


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
                    scan_completed=parsed_artifact.scan_completed,
                    exit_status=parsed_artifact.exit_status,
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
            orchestration_warnings: list[str] = []
            required_activities: list[str] = []
            missing_activities: list[str] = []
            if run_vulnerability:
                required_activities.append("vulnerability_correlation")
                vuln_config_value = payload.get("vulnerability_config")
                vuln_config = vuln_config_value if isinstance(vuln_config_value, VulnerabilityConfig) else VulnerabilityConfig(**dict(vuln_config_value or {}))
                vuln_status = resolve_vulnerability_source_status(vuln_config)
                if not vuln_status.available:
                    orchestration_warnings.append(
                        f"Vulnerability intelligence source is unavailable: {vuln_status.reason}. "
                        "Vulnerability correlation was not performed."
                    )
                    missing_activities.append("vulnerability_correlation")
                else:
                    if vuln_status.is_synthetic_fixture:
                        orchestration_warnings.append(
                            f"Vulnerability correlation used an explicitly configured offline fixture source ({vuln_status.reason})."
                        )
                    bundle = run_vulnerability_correlation(bundle, config=vuln_config)
            else:
                required_activities.append("vulnerability_correlation")
                missing_activities.append("vulnerability_correlation")
            scenario_context = payload.get("scenario_context") or None
            if scenario_context:
                orchestration_warnings.append(
                    "Stage C scenario evaluation used operator-supplied scenario_context assumptions (not discovered network facts)."
                )
            bundle, entry_points, modeled_scenarios, resolved_target_ids = _resolve_host_selectors_and_reachability(
                bundle, payload, active_granularity
            )
            transition_result = run_attack_transition_builder(
                bundle,
                entry_points=entry_points,
                modeled_scenarios=modeled_scenarios,
                scenario_context=scenario_context,
                granularity=active_granularity,
                config=analysis_config,
                allow_host_self_loops=bool(payload.get("allow_host_self_loops", False)),
                include_rejected=bool(payload.get("include_rejected", False)),
                entry_point_ids=payload.get("entry_point_ids"),
                target_ids=resolved_target_ids,
            )
            bundle = transition_result.bundle
            if not transition_result.paths:
                has_entries = bool(entry_points or payload.get("entry_point_ids") or any("entry_point" in a.tags for a in bundle.assets))
                has_targets = bool(resolved_target_ids or any("protected_target" in a.tags for a in bundle.assets))
                if not has_entries or not has_targets:
                    orchestration_warnings.append(
                        "No attack paths traced: entry points and protected targets must both be defined."
                    )
                elif not transition_result.transitions:
                    if not bundle.findings:
                        orchestration_warnings.append(
                            "No attack paths traced: no eligible vulnerability findings or modeled transitions exist."
                        )
                    else:
                        orchestration_warnings.append(
                            "No attack paths traced: no transitions satisfied open-port, AV:N, and reachability rules (cross-subnet hops require explicit modeled reachability)."
                        )
                else:
                    orchestration_warnings.append(
                        "No attack paths traced: no continuous route connects the selected entry points to the selected protected targets."
                    )
            effective_analysis_config = AnalysisConfiguration(
                max_paths=analysis_config.max_paths,
                max_depth=analysis_config.max_depth,
                title=analysis_config.title,
                extra_warnings=tuple(analysis_config.extra_warnings) + tuple(orchestration_warnings),
                context=analysis_config.context,
            )
            pipeline = run_security_assessment_bundle_pipeline(
                bundle, config=effective_analysis_config, granularity=active_granularity,
                include_rejected=bool(payload.get("include_rejected", False)),
                allow_host_self_loops=bool(payload.get("allow_host_self_loops", False)),
            )
            runner = self.risk_runner if risk_policy is None else RiskScoringRunner(risk_policy)
            risk_result = runner.run(
                bundle,
                transition_result.projection,
                transition_result.paths,
                business_impact=business_impact,
                required_activity_ids=tuple(required_activities),
                missing_required_activity_ids=tuple(missing_activities),
            )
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
            recommendations: tuple[Any, ...] = ()
            post_warnings: list[str] = []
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
                if not recommendations:
                    if not transition_result.paths:
                        post_warnings.append(
                            "No recommendations generated: remediation candidates are derived from baseline attack paths, and no paths were found."
                        )
                    else:
                        post_warnings.append(
                            "No recommendations generated: no eligible mitigation actions matched the traced baseline attack paths."
                        )
            self._finish(record, JobStatus.COMPLETED)
            base_warnings = tuple(pipeline.report.report_warnings) if pipeline.report else ()
            warnings = base_warnings + tuple(w for w in post_warnings if w not in base_warnings)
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
    "HostResolutionError",
    "LiveCollectionDisabledError",
    "OrchestrationError",
    "OrchestrationResult",
]
