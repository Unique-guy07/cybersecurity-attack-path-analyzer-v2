"""Pydantic v2 request and response contracts for M15.2."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScopeRequest(ApiModel):
    included: list[str] = Field(default_factory=list)
    excluded: list[str] = Field(default_factory=list)


class AnalysisConfigRequest(ApiModel):
    max_paths: int = Field(default=100, ge=1, le=10000)
    max_depth: int | None = Field(default=None, ge=0, le=1000)
    title: str | None = None
    context: list[str] | None = None


class ModeledReachabilityRequest(ApiModel):
    source_host: str = Field(min_length=1, max_length=255)
    target_host: str = Field(min_length=1, max_length=255)
    label: str | None = Field(default=None, max_length=200)
    condition: str | None = Field(default=None, max_length=200)
    weakness: str | None = Field(default=None, max_length=200)


class CreateAssessmentRequest(ApiModel):
    assessment_mode: Literal["legacy_network", "security_assessment"] = "security_assessment"
    name: str = Field(default="API Assessment", min_length=1, max_length=200)
    operator: str = Field(default="api", min_length=1, max_length=120)
    authorization_scope: list[str] = Field(default_factory=list)
    granularity: Literal["host", "service"] = "host"
    scope: ScopeRequest | None = None
    network: dict[str, Any] | str | None = None
    bundle_json: dict[str, Any] | str | None = None
    simulated_fixture: Any | None = None
    host_fixture: Any | None = None
    targets: list[str] = Field(default_factory=list)
    entry_points: list[dict[str, Any]] = Field(default_factory=list)
    entry_point_hosts: list[str] = Field(default_factory=list)
    protected_target_hosts: list[str] = Field(default_factory=list)
    modeled_scenarios: list[dict[str, Any]] = Field(default_factory=list)
    modeled_reachability: list[ModeledReachabilityRequest] = Field(default_factory=list)
    scenario_context: dict[str, Any] = Field(default_factory=dict)
    config: AnalysisConfigRequest = Field(default_factory=AnalysisConfigRequest)
    live_collection: bool = False


class SimulationActionRequest(ApiModel):
    action_type: str
    label: str = Field(min_length=1, max_length=200)
    target_asset_ids: list[str] = Field(default_factory=list)
    target_service_ids: list[str] = Field(default_factory=list)
    target_finding_ids: list[str] = Field(default_factory=list)
    target_transition_ids: list[str] = Field(default_factory=list)
    condition_overrides: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(default="API simulation", min_length=1, max_length=500)


class SimulationRequest(ApiModel):
    disabled_nodes: list[str] = Field(default_factory=list)
    disabled_edges: list[tuple[str, str]] = Field(default_factory=list)
    actions: list[SimulationActionRequest] = Field(default_factory=list)
    max_paths: int = Field(default=100, ge=1, le=10000)
    max_depth: int | None = Field(default=None, ge=0, le=1000)


class AssessmentResponse(BaseModel):
    model_config = ConfigDict(extra="allow")
    assessment_id: str
    name: str
    assessment_mode: str
    data_origin: str
    status: str
    granularity: str | None = None
    scope: list[str] = Field(default_factory=list)
    created_at: str
    updated_at: str
    error_message: str | None = None
    warnings: list[str] = Field(default_factory=list)


class AssessmentListResponse(BaseModel):
    assessments: list[AssessmentResponse]


class SimulationResponse(BaseModel):
    model_config = ConfigDict(extra="allow")
    simulation_id: str
    assessment_id: str
    status: str
    disclaimer: str
    result: dict[str, Any] = Field(default_factory=dict)


class ErrorResponse(BaseModel):
    error: dict[str, Any]
