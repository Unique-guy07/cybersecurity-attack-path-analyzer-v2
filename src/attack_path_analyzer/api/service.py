"""In-memory API application service delegating to M15.1 and M14."""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from enum import Enum
import json
from threading import RLock
from typing import Any, Mapping
from uuid import uuid4

from ..app.models import AssessmentMode, DataOrigin, JobStatus
from ..app.orchestrator import (
    AssessmentOrchestrator,
    HostResolutionError,
    LiveCollectionDisabledError,
    OrchestrationResult,
)
from ..discovery import NmapUnavailableError, OutOfScopeTargetError
from ..host_assessment import PlatformNotSupportedError
from ..mitigation import MitigationScenario, compare_mitigation
from ..remediation import (
    CrossAssessmentMitigationError,
    DomainMitigationScenario,
    InvalidMitigationScenarioError,
    InvalidMitigationTargetError,
    MitigationAction,
    MitigationActionType,
    MitigationConflictError,
    SIMULATION_DISCLAIMER,
    render_mitigation_json_report,
    simulate_domain_mitigation,
    summarize_mitigation_comparison,
)
from ..reporting import render_json_report, render_text_report
from ..models import Edge
from .config import ApiSettings
from .errors import ApiError
from .schemas import CreateAssessmentRequest, SimulationRequest


def jsonable(value: Any) -> Any:
    """Convert domain values to safe JSON-compatible values without persistence."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value):
        return {key: jsonable(item) for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list, set, frozenset)):
        return [jsonable(item) for item in value]
    if hasattr(value, "model_dump"):
        return jsonable(value.model_dump())
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


class AssessmentService:
    """Process-local registry; deliberately no database, files, or migrations."""

    def __init__(self, settings: ApiSettings | None = None, orchestrator: AssessmentOrchestrator | None = None) -> None:
        self.settings = settings or ApiSettings.from_env()
        self.orchestrator = orchestrator or AssessmentOrchestrator(
            enable_live_collection=self.settings.enable_live_collection
        )
        self._records: dict[str, OrchestrationResult] = {}
        self._failures: dict[str, tuple[dict[str, Any], str]] = {}
        self._simulations: dict[str, dict[str, Any]] = {}
        self._lock = RLock()

    def create(self, request: CreateAssessmentRequest, *, nmap_xml: bytes | None = None) -> OrchestrationResult:
        if request.live_collection and not self.settings.enable_live_collection:
            raise ApiError(403, "live_collection_disabled", "Live collection is disabled by server configuration")
        if nmap_xml is not None and len(nmap_xml) > self.settings.max_upload_bytes:
            raise ApiError(413, "upload_too_large", "Uploaded artifact exceeds the configured size limit")

        bundle_assessment_id: str | None = None
        if request.assessment_mode != AssessmentMode.LEGACY_NETWORK.value and request.bundle_json is not None:
            raw_bundle = request.bundle_json
            if isinstance(raw_bundle, str):
                try:
                    raw_bundle = json.loads(raw_bundle)
                except json.JSONDecodeError:
                    raw_bundle = None
            if isinstance(raw_bundle, Mapping) and isinstance(raw_bundle.get("assessment"), Mapping):
                raw_id = raw_bundle["assessment"].get("record_id") or raw_bundle["assessment"].get("assessment_id")
                if isinstance(raw_id, str) and raw_id.strip():
                    bundle_assessment_id = raw_id.strip()

        assessment_id = bundle_assessment_id or str(uuid4())
        config = request.config.model_dump(exclude_none=True)
        payload: dict[str, Any] = {
            "assessment_id": assessment_id,
            "name": request.name,
            "operator": request.operator,
            "authorization_scope": request.authorization_scope,
            "config": config,
        }
        if request.assessment_mode == AssessmentMode.LEGACY_NETWORK.value:
            if request.network is None:
                raise ApiError(400, "network_required", "legacy_network assessments require a network payload")
            try:
                result = self.orchestrator.run(
                    AssessmentMode.LEGACY_NETWORK, request.network,
                    data_origin=DataOrigin.UPLOADED, config=config, assessment_id=assessment_id,
                )
            except Exception as exc:
                raise ApiError(400, "assessment_failed", "The legacy network assessment could not be processed") from exc
        else:
            vuln_config: dict[str, Any] = {}
            if self.settings.vuln_cache_path:
                vuln_config["cache_path"] = self.settings.vuln_cache_path
            if self.settings.vuln_fixtures_dir:
                vuln_config["fixtures_dir"] = self.settings.vuln_fixtures_dir
            if self.settings.nvd_api_key:
                vuln_config["nvd_api_key"] = self.settings.nvd_api_key

            payload.update({
                "bundle_json": request.bundle_json,
                "simulated_fixture": request.simulated_fixture,
                "host_fixture": request.host_fixture,
                "targets": request.targets,
                "entry_points": request.entry_points,
                "entry_point_hosts": request.entry_point_hosts,
                "protected_target_hosts": request.protected_target_hosts,
                "modeled_scenarios": request.modeled_scenarios,
                "modeled_reachability": [item.model_dump() for item in request.modeled_reachability],
                "scenario_context": request.scenario_context or None,
                "live_collection": request.live_collection,
                "scope": request.scope.model_dump() if request.scope else None,
            })
            if vuln_config:
                payload["vulnerability_config"] = vuln_config
            if nmap_xml is not None:
                payload["nmap_xml"] = nmap_xml
            origin = DataOrigin.LIVE_COLLECTED if request.live_collection else (
                DataOrigin.SIMULATED if request.simulated_fixture is not None else DataOrigin.UPLOADED
            )
            if request.granularity:
                payload["granularity"] = request.granularity
            try:
                result = self.orchestrator.run(
                    AssessmentMode.SECURITY_ASSESSMENT, payload,
                    data_origin=origin, config=config, assessment_id=assessment_id,
                    granularity=request.granularity,
                )
            except LiveCollectionDisabledError as exc:
                raise ApiError(403, "live_collection_disabled", "Live collection is disabled by server configuration") from exc
            except OutOfScopeTargetError as exc:
                raise ApiError(400, "out_of_scope_target", "Requested targets are outside the authorized collection scope") from exc
            except HostResolutionError as exc:
                raise ApiError(400, "invalid_host_selection", str(exc)) from exc
            except (NmapUnavailableError, PlatformNotSupportedError) as exc:
                raise ApiError(503, "service_unavailable", "Required collection capability is unavailable in this environment") from exc
            except Exception as exc:
                raise ApiError(400, "assessment_failed", "The security assessment could not be processed") from exc
        with self._lock:
            self._records[result.assessment.assessment_id] = result
        return result

    def get(self, assessment_id: str) -> OrchestrationResult:
        with self._lock:
            result = self._records.get(assessment_id)
        if result is None:
            raise ApiError(404, "assessment_not_found", "Assessment was not found")
        return result

    def list(self) -> list[OrchestrationResult]:
        with self._lock:
            return list(self._records.values())

    def status(self, result: OrchestrationResult) -> dict[str, Any]:
        record = jsonable(result.assessment)
        record["warnings"] = list(result.warnings)
        return record

    def section(self, result: OrchestrationResult, kind: str) -> dict[str, Any]:
        if result.mode is AssessmentMode.LEGACY_NETWORK and kind in {"findings", "risk-summary", "recommendations"}:
            raise ApiError(409, "mode_not_supported", f"{kind} is available only for security_assessment mode")
        if kind == "topology":
            graph = result.legacy_network.graph if result.legacy_network else (
                result.transition_result.projection.graph if result.transition_result else None
            )
            if graph is None:
                return {"assessment_id": result.assessment.assessment_id, "nodes": [], "edges": []}
            return {
                "assessment_id": result.assessment.assessment_id,
                "nodes": [jsonable(graph.get_node(node_id)) for node_id in graph.node_ids()],
                "edges": [jsonable(edge) for edge in graph.edges()],
                "warnings": list(result.warnings),
            }
        if kind == "paths":
            if result.transition_result is not None:
                return {
                    "assessment_id": result.assessment.assessment_id,
                    "paths": jsonable(result.transition_result.paths),
                    "warnings": list(result.warnings),
                }
            legacy_paths: list[dict[str, Any]] = []
            critical_nodes: list[Any] = []
            critical_edges: list[Any] = []
            if result.report is not None:
                shortest_set = set(result.report.shortest_paths or ())
                enumerated = result.report.path_enumeration.paths if result.report.path_enumeration else ()
                for idx, node_seq in enumerate(enumerated, start=1):
                    legacy_paths.append({
                        "path_id": f"legacy-path-{idx}",
                        "nodes": list(node_seq),
                        "node_ids": list(node_seq),
                        "length": max(0, len(node_seq) - 1),
                        "is_shortest": node_seq in shortest_set,
                        "verification_status": result.report.verification_status,
                    })
                if result.report.critical_node_analysis is not None:
                    critical_nodes = jsonable(result.report.critical_node_analysis)
                if result.report.critical_edge_analysis is not None:
                    critical_edges = jsonable(result.report.critical_edge_analysis)
            return {
                "assessment_id": result.assessment.assessment_id,
                "paths": legacy_paths,
                "critical_nodes": critical_nodes,
                "critical_edges": critical_edges,
                "warnings": list(result.warnings),
            }
        if kind == "findings":
            findings = result.bundle.findings if result.bundle else ()
            return {"assessment_id": result.assessment.assessment_id, "findings": jsonable(findings), "warnings": list(result.warnings)}
        if kind == "risk-summary":
            summary = result.risk_result.summary if result.risk_result else None
            summary_payload = jsonable(summary)
            if isinstance(summary_payload, dict) and result.bundle is not None:
                asset_summaries = summary_payload.get("asset_summaries")
                if isinstance(asset_summaries, list):
                    assets_by_id = {a.record_id: a for a in result.bundle.assets}
                    hosts_by_id = {h.record_id: h for h in result.bundle.hosts}
                    hosts_by_asset_id = {h.asset_id: h for h in result.bundle.hosts}
                    services_by_asset_id = {s.asset_id: s for s in result.bundle.services}
                    for item in asset_summaries:
                        if not isinstance(item, dict):
                            continue
                        aid = item.get("asset_id")
                        asset = assets_by_id.get(aid) if isinstance(aid, str) else None
                        if asset is None:
                            continue
                        item.setdefault("asset_type", asset.asset_type)
                        if asset.asset_type == "host":
                            host = hosts_by_asset_id.get(asset.record_id)
                            if host is not None and host.hostname != asset.display_name:
                                item.setdefault("asset_name", f"{host.hostname} ({asset.display_name})")
                            else:
                                item.setdefault("asset_name", asset.display_name)
                        elif asset.asset_type == "service":
                            svc = services_by_asset_id.get(asset.record_id)
                            if svc is not None:
                                product_info = " ".join(
                                    part for part in (svc.product, svc.version) if part
                                )
                                base_name = f"{svc.service_name} ({svc.port_number}/{svc.protocol})"
                                item.setdefault(
                                    "asset_name",
                                    f"{base_name} — {product_info}" if product_info else base_name,
                                )
                                host = hosts_by_id.get(svc.host_id)
                                if host is not None:
                                    item.setdefault("asset_detail", host.hostname)
                            else:
                                item.setdefault("asset_name", asset.display_name)
                        else:
                            item.setdefault("asset_name", asset.display_name)
            return {"assessment_id": result.assessment.assessment_id, "summary": summary_payload, "warnings": list(result.warnings)}
        if kind == "recommendations":
            return {"assessment_id": result.assessment.assessment_id, "recommendations": jsonable(result.recommendations), "warnings": list(result.warnings)}
        raise ApiError(404, "section_not_found", "Requested assessment section was not found")

    def simulate(self, assessment_id: str, request: SimulationRequest) -> dict[str, Any]:
        result = self.get(assessment_id)
        simulation_id = str(uuid4())
        try:
            if result.mode is AssessmentMode.LEGACY_NETWORK:
                if request.actions:
                    raise ApiError(409, "mode_not_supported", "Domain mitigation actions require security_assessment mode")
                scenario = MitigationScenario(
                    disabled_nodes=request.disabled_nodes,
                    disabled_edges=[Edge(source, target) for source, target in request.disabled_edges],
                )
                compared = compare_mitigation(result.legacy_network.graph, scenario, max_paths=request.max_paths, max_depth=request.max_depth)
                body = jsonable(compared)
                stored = {
                    "simulation_id": simulation_id,
                    "assessment_id": assessment_id,
                    "status": "completed",
                    "disclaimer": SIMULATION_DISCLAIMER,
                    "result": body,
                }
            else:
                if not request.actions:
                    raise ApiError(400, "actions_required", "security_assessment simulations require at least one action")
                actions = tuple(MitigationAction(
                    assessment_id=assessment_id,
                    action_type=MitigationActionType(item.action_type),
                    label=item.label,
                    target_asset_ids=tuple(item.target_asset_ids),
                    target_service_ids=tuple(item.target_service_ids),
                    target_finding_ids=tuple(item.target_finding_ids),
                    target_transition_ids=tuple(item.target_transition_ids),
                    condition_overrides=item.condition_overrides,
                    rationale=item.rationale,
                ) for item in request.actions)
                scenario = DomainMitigationScenario(assessment_id, "API simulation", actions, datetime.now(timezone.utc))
                comparison = simulate_domain_mitigation(
                    scenario, bundle=result.bundle, projection=result.transition_result.projection,
                    baseline_paths=result.transition_result.paths,
                    baseline_finding_scores=result.risk_result.finding_scores,
                    baseline_transition_scores=result.risk_result.transition_scores,
                    baseline_path_scores=result.risk_result.path_scores,
                    entry_point_ids=result.entry_point_ids,
                    target_ids=result.target_ids,
                    max_paths=request.max_paths, max_depth=request.max_depth,
                    as_of=result.risk_result.summary.as_of,
                    baseline_context=result.scenario_context,
                )
                delta_summary = summarize_mitigation_comparison(comparison)
                body = jsonable(comparison)
                stored = {
                    "simulation_id": simulation_id,
                    "assessment_id": assessment_id,
                    "status": "completed",
                    "disclaimer": SIMULATION_DISCLAIMER,
                    "result": body,
                    "delta_summary": jsonable(delta_summary),
                }
        except ApiError:
            raise
        except (CrossAssessmentMitigationError, MitigationConflictError) as exc:
            raise ApiError(409, "mitigation_conflict", str(exc)) from exc
        except (InvalidMitigationTargetError, InvalidMitigationScenarioError, ValueError) as exc:
            raise ApiError(400, "invalid_simulation", str(exc)) from exc
        except Exception as exc:
            raise ApiError(400, "simulation_failed", "The simulation could not be processed") from exc
        with self._lock:
            self._simulations[simulation_id] = stored
        return stored

    def get_simulation(self, assessment_id: str, simulation_id: str) -> dict[str, Any]:
        with self._lock:
            item = self._simulations.get(simulation_id)
        if item is None or item["assessment_id"] != assessment_id:
            raise ApiError(404, "simulation_not_found", "Simulation was not found")
        return item

    def report(self, result: OrchestrationResult, fmt: str) -> tuple[str, str]:
        if result.report is None:
            raise ApiError(404, "report_not_found", "No report is available for this assessment")
        if fmt == "text":
            return render_text_report(result.report), "text/plain; charset=utf-8"
        return render_json_report(result.report), "application/json"
