# M15 Final Architecture and Implementation Plan

**Project:** Cybersecurity Attack-Path and Network Weakness Analyzer\
**Milestone:** M15 — Application Development and End-to-End Integration\
**Status:** Finalized Architecture (Pre-Implementation M15.0 Design Draft — Historical)\
**Baseline:** Frozen M1–M14 (`1,289` passing `unittest` tests via `PYTHONPATH=".;src"`)

> [!WARNING]
> **Historical Pre-Implementation Document — Do Not Use as Current Implementation Spec**
>
> This document records the original **M15.0 pre-implementation planned architecture**. Several planned components and design decisions described below were **not implemented** or changed during M15.2–M15.5 (for example: SQLite `AssessmentRepository` / `repository.py`, `@dagrejs/dagre`, `202` async background task dispatch, `kind=mitigation` report export, and a separate `/assessments/:id/compare/:simId` route; the implemented backend uses process-local in-memory state).
>
> **Authoritative documentation for the actual M15.5 implementation:**
> - [M15_5_FINAL_STABILIZATION_REPORT.md](M15_5_FINAL_STABILIZATION_REPORT.md)
> - [API_DOCUMENTATION.md](API_DOCUMENTATION.md)
> - [FRONTEND_DOCUMENTATION.md](FRONTEND_DOCUMENTATION.md)
> - [INSTALLATION_AND_EXECUTION_GUIDE.md](INSTALLATION_AND_EXECUTION_GUIDE.md)

---

## 1. Final Architecture Overview

The M15 application wraps the frozen M1–M14 standard-library Python core in a layered web architecture without modifying M1–M14 domain modules or duplicating their logic:

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Frontend: React + TypeScript + Vite + Tailwind CSS + @xyflow/react       │
│ Location: frontend/ (separate workspace directory)                       │
│ Pages: Dashboard, New Assessment, Topology, Attack-Path Explorer,        │
│        Vulnerability & Risk Analysis, Mitigation Simulator,              │
│        Before-and-After Comparison, Reports                              │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │ HTTP / JSON (REST API, /api/v1)
┌────────────────────────────────────▼─────────────────────────────────────┐
│ API Layer: FastAPI + Pydantic v2 + Uvicorn                               │
│ Location: src/attack_path_analyzer/api/                                  │
│ Responsibilities: Request/response schemas, upload size limits, CORS,    │
│                   server-side ENABLE_LIVE_COLLECTION guard,              │
│                   background task dispatch, domain-to-HTTP error mapping │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │
┌────────────────────────────────────▼─────────────────────────────────────┐
│ Application Integration Layer                                            │
│ Location: src/attack_path_analyzer/app/                                  │
│ Responsibilities:                                                        │
│  - AssessmentOrchestrator (routes Legacy M1–M7 vs Full M8–M14 workflows) │
│  - BundleMerger (unifies M9 Discovery + M10 Host into one M8 bundle)     │
│  - RiskScoringRunner (orchestrates M13 scoring + summary + ranking)      │
│  - AssessmentRepository (SQLite WAL persistence for assessments/runs)    │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │ Reuses frozen M1–M14 (unmodified)
┌────────────────────────────────────▼─────────────────────────────────────┐
│ Frozen Core: src/attack_path_analyzer/                                   │
│  M1–M7: models, graph, multigraph, traversal, conditions, analysis,      │
│         mitigation, reporting, loader, pipeline                          │
│  M8:    security_models, security_serialization, graph_projection        │
│  M9:    discovery      M10: host_assessment    M11: vulnerability        │
│  M12:   attack_transitions   M13: risk_scoring  M14: remediation         │
└──────────────────────────────────────────────────────────────────────────┘
```

### Key Architectural Principles
1. **Frozen Core**: M1–M14 modules remain unmodified. All new Python code lives in `src/attack_path_analyzer/app/` (integration/persistence) and `src/attack_path_analyzer/api/` (HTTP/FastAPI).
2. **Clean Packaging**: A root `pyproject.toml` establishes editable installation (`attack_path_analyzer`) while preserving `main.py` CLI compatibility.
3. **Dual-Mode Separation**: Legacy Network Mode (M1–M7) and Full Security Assessment Mode (M8–M14) are explicitly separated across UI, API schemas, orchestrator paths, and persistence metadata.
4. **Safe-by-Default Execution**: `ENABLE_LIVE_COLLECTION=false` by default; all simulations remain strictly hypothetical in-memory models.

---

## 2. Existing M1–M14 Module Integration Map

### M1–M8 Core Modules (`src/attack_path_analyzer/`)
- **Graph & Traversal (`models.py`, `graph.py`, `multigraph.py`, `traversal.py`)**: `Node`, `Edge`, `DirectedGraph`, `MultiDirectedGraph`, `MultiEdge`, `bfs_reachable`, `bfs_shortest_path`, `dfs_traversal`, `find_simple_paths`, `PathEnumerationResult`.
- **Conditions & Analysis (`conditions.py`, `analysis.py`, `mitigation.py`)**: `validate_condition_syntax`, `get_condition_identifiers`, `evaluate_condition`, `NodeImpact`, `EdgeImpact`, `analyze_critical_nodes`, `analyze_critical_edges`, `MitigationScenario`, `MitigationComparisonResult`, `compare_mitigation`.
- **Ingestion, Orchestration & Reporting (`loader.py`, `pipeline.py`, `reporting.py`, `main.py`)**: `LoadedNetwork`, `load_network_from_dict`, `load_network_from_json`, `load_security_assessment_bundle`, `load_security_assessment_bundle_json`, `AnalysisConfiguration`, `SecurityPipelineResult`, `run_analysis_pipeline`, `run_security_assessment_pipeline`, `run_security_assessment_bundle_pipeline`, `AnalysisReport`, `build_analysis_report`, `render_text_report`, `render_json_report`.
- **M8 Domain & Projection (`security_models.py`, `security_serialization.py`, `graph_projection.py`)**: `Assessment`, `Asset`, `Host`, `Service`, `Observation`, `Evidence`, `Finding`, `AttackTransition`, `VerificationStatus`, `EvidenceType`, `ConfidenceLevel`, `TransitionEvaluationStatus`, `FrozenDict`, `PROHIBITED_SECRET_PATTERNS`, `validate_security_records`, `LoadedAssessmentBundle`, `serialize_assessment_bundle`, `load_assessment_bundle`, `load_assessment_bundle_json`, `canonical_json`, `ProjectionGranularity` (`HOST`, `SERVICE`), `GraphProjection`, `ProjectionCollision`, `ProjectionSelfLoop`, `default_neutral_selector`.

### M9–M14 Subpackages
- **M9 (`discovery/`)**: `CollectionScope`, `OutOfScopeTargetError`, `DiscoveryConfig`, `SimulatedDiscoveryAdapter`, `SocketDiscoveryAdapter`, `NmapDiscoveryAdapter`, `parse_nmap_xml`, `synthesize_discovery_bundle`, `run_network_discovery` (`..security_models`, `..security_serialization`, `..pipeline`).
- **M10 (`host_assessment/`)**: `HostAssessmentConfig`, `SimulatedSystemAdapter`, `WindowsSystemAdapter`, `synthesize_host_assessment_bundle`, `run_host_assessment` (`..security_models`, `..security_serialization`, `..pipeline`).
- **M11 (`vulnerability/`)**: `VulnerabilityConfig`, `SqliteVulnerabilityCache`, `OfflineNvdFixtureProvider`, `OfflineCisaKevFixtureProvider`, `NvdApiProvider`, `CisaKevProvider`, `run_vulnerability_correlation` (`..security_models`, `..security_serialization`).
- **M12 (`attack_transitions/`)**: `AssessmentEntryPoint`, `ModeledScenarioTransition`, `TraceableAttackPath`, `PathTracer`, `filter_feasible_paths`, `serialize_attack_path`, `deserialize_attack_path`, `export_assessment_bundle`, `TransitionBuilderResult`, `run_attack_transition_builder` (`..security_models`, `..security_serialization`, `..graph_projection`, `..multigraph`, `..graph`, `..traversal`, `..conditions`, `..pipeline`).
- **M13 (`risk_scoring/`)**: `RiskView`, `RiskBand`, `RiskScoreStatus`, `CoverageStatus`, `RiskScoringPolicy`, `BusinessImpactInput`, `RiskScore`, `AssetRiskSummary`, `AssessmentRiskSummary`, `score_finding`, `score_transition`, `score_attack_path`, `build_assessment_risk_summary`, `prioritize_risks`, `evaluate_coverage`, `serialize_model`, `deserialize_model` (`..security_models`, `..graph_projection`).
- **M14 (`remediation/`)**: `MitigationActionType`, `MitigationAction`, `DomainMitigationScenario`, `DomainMitigationComparison`, `RemediationRecommendation`, `SIMULATION_DISCLAIMER`, `simulate_domain_mitigation`, `validate_mitigation_scenario`, `generate_candidate_mitigations`, `recommend_remediations`, `summarize_mitigation_comparison`, `render_mitigation_json_report`, `render_mitigation_text_report` (`..security_models`, `..security_serialization`, `..graph_projection`, `..traversal`, `..conditions`, `..attack_transitions.*`, `..risk_scoring.*`).

---

## 3. Both Supported Input Modes and Their Workflows

The application explicitly distinguishes two assessment modes (`assessment_mode: "legacy_network" | "security_assessment"`) and never silently treats a legacy M1–M7 JSON as a complete M8–M14 security assessment bundle.

### Mode A: Legacy Network Mode (`legacy_network`, M1–M7)
- **Inputs**: M1–M7 network JSON (`schema_version` `"1.0"` or `"1.1"`, such as `examples/enterprise_network.json` or `examples/conditional_network.json`), optional active `context` identifiers, `max_paths`, `max_depth`, and optional `MitigationScenario` (`disabled_nodes`, `disabled_edges`).
- **Workflow**:
  1. Validate and load via `load_network_from_dict` / `load_network_from_json`.
  2. Execute `run_analysis_pipeline(graph, scenario, config, metadata, context)`.
  3. Persist `LoadedNetwork` JSON + `AnalysisReport` JSON in SQLite under `assessment_mode="legacy_network"`.
- **Supported Capabilities**: Network topology visualization (`DirectedGraph` nodes/edges, entry points, protected targets), simple attack paths, shortest paths, critical-node and critical-edge impact analysis, legacy M4 edge/node mitigation comparison, and M1–M7 `AnalysisReport` export (text/JSON) with `verification_status="not_verified"`.
- **Explicitly Excluded**: M11 vulnerability correlation, M13 risk scoring, and M14 domain remediation are marked `not_applicable` for `legacy_network` assessments in API and UI responses (no fabricated findings, evidence, or verification statuses).

### Mode B: Full Security Assessment Mode (`security_assessment`, M8–M14)
- **Inputs**:
  - `bundle_json`: Canonical M8–M12 `LoadedAssessmentBundle` JSON.
  - `nmap_xml`: Uploaded Nmap XML file + authorized `CollectionScope` (included/excluded IPs/CIDRs) + optional M10 host fixture.
  - `simulated_fixture`: Built-in or uploaded simulated discovery/host fixture + `CollectionScope`.
  - `live_collection`: Authorized live M9 (`NmapDiscoveryAdapter` / `SocketDiscoveryAdapter`) and/or M10 (`WindowsSystemAdapter`) **only** when `ENABLE_LIVE_COLLECTION=true` on the server.
- **Workflow**:
  1. **Scope & Provenance Tagging**: Validate targets via M9 `CollectionScope` and tag provenance (`uploaded`, `simulated`, or `live_collected`).
  2. **Ingestion & Unification**: Run M9 (`parse_nmap_xml` / `run_network_discovery`) and/or M10 (`run_host_assessment`), then merge into one `LoadedAssessmentBundle` via `BundleMerger` (`validate_security_records`).
  3. **Vulnerability Correlation (M11)**: Run `run_vulnerability_correlation` against `SqliteVulnerabilityCache` or offline NVD/CISA KEV fixtures.
  4. **Transition Synthesis & Path Tracing (M12)**: Run `run_attack_transition_builder` (with `entry_points`, `modeled_scenarios`, `scenario_context`, `granularity`) → `TransitionBuilderResult`.
  5. **Legacy Graph Summary (M1–M8)**: Run `run_analysis_pipeline(projection.graph)` for critical node/edge analysis and `AnalysisReport`.
  6. **Risk Scoring & Prioritization (M13)**: Run `score_finding`, `score_transition`, `score_attack_path`, `build_assessment_risk_summary`, and `prioritize_risks`.
  7. **Remediation Ranking (M14)**: Run `recommend_remediations` (and on-demand `simulate_domain_mitigation`).
  8. **Persistence & Reporting**: Persist canonical bundle, M12 paths, M13 scores/summary, M14 recommendations, and M1–M7 report in SQLite.

---

## 4. Nmap Integration Design

1. **Uploaded Nmap XML (Always Available)**:
   - Uses M9 `parse_nmap_xml` (`discovery/parser.py`) and `SimulatedDiscoveryAdapter` (`discovery/adapters.py`) with `DiscoveryConfig.max_xml_size_bytes` enforcement.
   - Parsed hosts are filtered against the user-supplied `CollectionScope` and tagged with `provenance="uploaded"`.
2. **Live Nmap Scanning (Disabled by Default)**:
   - Reuses M9 `NmapDiscoveryAdapter` (`discovery/adapters.py`) exclusively—no custom Nmap wrapper or scanner is created.
   - `NmapDiscoveryAdapter` executes with `shell=False`, fixed `_ALLOWED_FLAGS` (`-sT`, `-sU`, `-Pn`, `-n`), `--host-timeout`, and `CollectionScope`-validated literal IP addresses only.
   - Missing Nmap binary raises `NmapUnavailableError` → mapped to HTTP `503 Service Unavailable`.

---

## 5. Live Collection Security Controls

- **Server-Side Gate**: Controlled strictly by environment/server config `ENABLE_LIVE_COLLECTION=false` (default). Frontend requests cannot override or enable live collection; any request specifying `live_collection` when disabled returns `403 Forbidden`.
- **Scope Enforcement**: All discovery targets (even for simulated/uploaded Nmap filtering) must pass M9 `CollectionScope.validate_targets(...)` (literal IP/CIDR allow-list and deny-list, no DNS resolution). `OutOfScopeTargetError` returns `400 Bad Request`.
- **No Arbitrary Command Execution**: API inputs never reach `shell=True`, `os.system`, or raw CLI flags. Only typed parameters (`ports`, `protocols`, `timeout_seconds`, literal IPs) validated by Pydantic and `DiscoveryConfig` are passed to M9 adapters.
- **Provenance Distinction**: Every assessment records `data_origin` (`uploaded` | `simulated` | `live_collected`) in metadata and UI headers so operators always know whether observations came from an uploaded artifact, a simulation fixture, or a live authorized scan.

---

## 6. Backend Architecture

### Package Layout
- `pyproject.toml`: Defines package `attack_path_analyzer` rooted at `src/` (`[tool.setuptools.packages.find] where = ["src"]`), keeping `main.py` working and eliminating `PYTHONPATH` workarounds.
- `src/attack_path_analyzer/app/`:
  - `models.py`: `AssessmentMode` (`legacy_network`, `security_assessment`), `DataOrigin` (`uploaded`, `simulated`, `live_collected`), `JobStatus` (`pending`, `running`, `completed`, `failed`), `AssessmentRecord`, `SimulationRecord`.
  - `bundle_merger.py`: `BundleMerger` combining M9 `DiscoveryBundle` + M10 `LoadedAssessmentBundle` into a single `LoadedAssessmentBundle` under one `Assessment` ID, verified by `validate_security_records`.
  - `risk_runner.py`: `RiskScoringRunner` wrapping M13 `score_finding`, `score_transition`, `score_attack_path`, `build_assessment_risk_summary`, and `prioritize_risks` (preserving strict `ACCEPTED` vs `POTENTIAL_UNVERIFIED` separation).
  - `orchestrator.py`: `AssessmentOrchestrator` executing Mode A (`legacy_network`) or Mode B (`security_assessment`) end-to-end and updating job state.
  - `repository.py`: `AssessmentRepository` managing SQLite persistence.
- `src/attack_path_analyzer/api/`:
  - `config.py`: `ApiSettings` (`ENABLE_LIVE_COLLECTION=False`, `APP_DATA_DIR`, `MAX_UPLOAD_BYTES=10_485_760`, `CORS_ORIGINS`, `VULN_CACHE_PATH`).
  - `main.py`: FastAPI app factory, CORS middleware, exception handlers, optional static serving of `frontend/dist`.
  - `schemas.py`: Pydantic v2 request/response DTOs.
  - `routers/`: `assessments.py`, `simulations.py`, `reports.py`.

---

## 7. API Endpoint Specification

Base prefix: `/api/v1`. All JSON errors use `{"error": {"code": str, "message": str, "details": Any}}`.

| Method & Endpoint | Purpose | Request / Query | Response & Status |
| :--- | :--- | :--- | :--- |
| `GET /health` | Liveness, runtime mode (`live_collection_enabled`), version | — | `200` `HealthResponse` |
| `GET /assessments` | List assessments with mode, origin, status | `limit`, `offset`, `mode` | `200` `AssessmentListResponse` |
| `POST /assessments` | Create & enqueue assessment (Mode A or Mode B) | `CreateAssessmentRequest` (JSON or multipart upload) | `202` `AssessmentStatusResponse` |
| `GET /assessments/{id}` | Poll job status, warnings, provenance metadata | — | `200` `AssessmentStatusResponse` |
| `GET /assessments/{id}/topology` | Graph nodes, edges, multigraph edges, collisions, self-loops | `granularity=host\|service` | `200` `TopologyResponse` |
| `GET /assessments/{id}/paths` | Attack paths, feasibility, critical nodes & edges | `feasible_only`, `target_id`, `limit` | `200` `AttackPathsResponse` |
| `GET /assessments/{id}/findings` | M11/M8 findings, CVEs, KEV flags, `VerificationStatus` (Mode B only) | `severity`, `verification_status` | `200` `FindingsResponse` (`409` if Mode A) |
| `GET /assessments/{id}/risk-summary` | M13 `AssessmentRiskSummary`, asset summaries, ranked scores (Mode B only) | `view`, `dimension` | `200` `RiskSummaryResponse` (`409` if Mode A) |
| `POST /assessments/{id}/simulations` | Run hypothetical mitigation (M4 for Mode A; M14 `simulate_domain_mitigation` for Mode B) | `MitigationSimulationRequest` | `201` `MitigationSimulationResponse` (with `SIMULATION_DISCLAIMER`) |
| `GET /assessments/{id}/simulations/{sim_id}` | Retrieve saved simulation & before/after delta | — | `200` `MitigationSimulationResponse` |
| `GET /assessments/{id}/recommendations` | M14 ranked `RemediationRecommendation` list (Mode B only) | — | `200` `RecommendationsResponse` (`409` if Mode A) |
| `GET /assessments/{id}/reports/export` | Export M1–M7 (`analysis`) or M14 (`mitigation`) report | `kind=analysis\|mitigation`, `format=json\|text`, `simulation_id` | `200` JSON or `text/plain` attachment |

### Error Mapping
- `400 Bad Request`: `OutOfScopeTargetError`, `InvalidMitigationScenarioError`, `InvalidMitigationTargetError`, `EvaluationConflictError`, malformed JSON/XML, schema validation errors.
- `403 Forbidden`: Live collection requested when `ENABLE_LIVE_COLLECTION=false`.
- `404 Not Found`: Unknown `assessment_id` or `simulation_id`.
- `409 Conflict`: `CrossAssessmentMitigationError`, `CrossAssessmentMappingError`, `MitigationConflictError`, or requesting M11/M13/M14 endpoints on a `legacy_network` assessment.
- `413 Content Too Large`: Upload exceeds `MAX_UPLOAD_BYTES`.
- `503 Service Unavailable`: `NmapUnavailableError`, `PlatformNotSupportedError`.

---

## 8. Frontend Page and Component Architecture

Located in `frontend/` using **React + TypeScript + Vite + Tailwind CSS + `@xyflow/react` + `@dagrejs/dagre`**:

1. **Dashboard (`/`)**: Assessment portfolio table showing `assessment_mode` (`Legacy M1–M7` vs `Security M8–M14`), `data_origin` badge, job status, and peak risk separated strictly by `RiskView` (`ACCEPTED` vs `POTENTIAL_UNVERIFIED`—never merged).
2. **New Assessment (`/assessments/new`)**: Two-tab wizard:
   - *Legacy Network (M1–M7)*: Upload or paste M1–M7 JSON, optional condition context, `max_paths`, `max_depth`.
   - *Security Assessment (M8–M14)*: Select `Bundle JSON`, `Nmap XML`, `Simulated Fixture`, or `Live Collection` (disabled/locked in UI unless `/health` reports `live_collection_enabled=true`), configure `CollectionScope` (included/excluded CIDRs), `granularity`, and `max_paths`.
3. **Network Topology (`/assessments/:id/topology`)**: `@xyflow/react` interactive canvas with `dagre` auto-layout, `HOST`/`SERVICE` toggle (Mode B), entry-point/protected-target markers, critical node/edge highlights, and collision/self-loop drawer.
4. **Attack-Path Explorer (`/assessments/:id/paths`)**: Filterable path list, hop-by-hop transition details, condition & provenance badges (`CONDITIONS_SATISFIED`, `EVALUATION_INCOMPLETE`, `NOT_EVALUATED`), and click-to-highlight on topology.
5. **Vulnerability & Risk Analysis (`/assessments/:id/risk`)**: Mode B view displaying M11 findings (CVE, CVSS, KEV, explicit `UNVERIFIED`/`VERIFIED`/`REJECTED` badges) and M13 `AssessmentRiskSummary` + `AssetRiskSummary` coverage table, keeping `ACCEPTED` and `POTENTIAL_UNVERIFIED` in separate panels.
6. **Mitigation Simulator (`/assessments/:id/simulate`)**: Prominent `SIMULATION_DISCLAIMER` banner; Mode B `DomainMitigationScenario` builder (`FIREWALL_BLOCK`, `PATCH_FINDING`, `DISABLE_SERVICE`, `ISOLATE_ASSET`, `CONDITION_OVERRIDE`) + M14 ranked recommendations sidebar; Mode A node/edge disable builder.
7. **Before-and-After Comparison (`/assessments/:id/compare/:simId`)**: Side-by-side baseline vs. mitigated metrics (`MitigationDeltaSummary`, `TargetMitigationOutcome`, `PathMitigationOutcome` statuses, and enumeration-completeness warnings).
8. **Reports (`/assessments/:id/reports`)**: Preview and download M1–M7 `AnalysisReport` and M14 mitigation reports in JSON or plain-text.

---

## 9. Database Design

**SQLite** (`sqlite3` stdlib, WAL mode, `PRAGMA foreign_keys = ON`, `busy_timeout = 10000`) at `${APP_DATA_DIR}/assessments.db`, separate from M11's `${APP_DATA_DIR}/vuln_cache.db`:

- **`assessments`**: `assessment_id TEXT PK`, `name TEXT`, `assessment_mode TEXT` (`legacy_network|security_assessment`), `data_origin TEXT` (`uploaded|simulated|live_collected`), `status TEXT` (`pending|running|completed|failed`), `granularity TEXT`, `scope_json TEXT`, `config_json TEXT`, `error_message TEXT`, `created_at TEXT`, `updated_at TEXT`.
- **`assessment_bundles`**: `assessment_id TEXT PK FK`, `bundle_json TEXT` (canonical M8 JSON or legacy `LoadedNetwork` JSON), `content_digest TEXT`.
- **`assessment_artifacts`**: `assessment_id TEXT PK FK`, `paths_json TEXT`, `scores_json TEXT`, `risk_summary_json TEXT`, `recommendations_json TEXT`, `analysis_report_json TEXT`, `updated_at TEXT`.
- **`mitigation_simulations`**: `simulation_id TEXT PK`, `assessment_id TEXT FK`, `scenario_json TEXT`, `comparison_json TEXT`, `delta_summary_json TEXT`, `mitigation_report_json TEXT`, `created_at TEXT`.

**Ephemeral vs. Persisted**: Raw uploaded Nmap XML/JSON payloads are validated in memory and discarded after canonical synthesis; `GraphProjection`, `DirectedGraph`, and `MultiDirectedGraph` are reconstructed deterministically from `bundle_json`.

---

## 10. Python Runtime and Dependency Decisions

- **Primary Runtime**: Prefer **Python 3.14.3** (the existing workspace environment).
- **Verification Gate**: At the start of M15.1/M15.2, verify installation of `fastapi`, `uvicorn`, `pydantic`, `python-multipart`, and `httpx` in a dedicated virtual environment on Python 3.14.3 using prebuilt Windows wheels (`--only-binary=:all:` check) without altering M1–M14's stdlib-only core.
- **Fallback Plan**: If `pydantic-core` or another web dependency lacks a compatible Python 3.14.3 Windows wheel or fails runtime tests, provision a separate **Python 3.12 or 3.13** `.venv` for the web runtime and document the exact selected Python version and pinned `requirements-web.txt` versions.
- **M1–M14 Core**: `requirements.txt` remains unchanged (zero third-party runtime dependencies for M1–M14).

---

## 11. Security and Data Protection Requirements

1. **No Secret Persistence**: All Mode B bundles pass through `validate_security_records` and `serialize_assessment_bundle`, rejecting `PROHIBITED_SECRET_PATTERNS` and `_SECRET_KEY_PARTS` (`password`, `private_key`, `credential`, `secret`).
2. **Verification & Epistemic Integrity**: Never promote `UNVERIFIED` findings/transitions to `VERIFIED` automatically; never merge `RiskView.ACCEPTED` and `RiskView.POTENTIAL_UNVERIFIED`; preserve `verification_status="not_verified"` on M1–M7 reports.
3. **Hypothetical Simulations Only**: M14 simulations are non-destructive and always include `SIMULATION_DISCLAIMER`; no real host/firewall/service mutation APIs exist.
4. **Input & Upload Hardening**: Enforce `MAX_UPLOAD_BYTES` (10 MB), strict Pydantic schemas, M9 `CollectionScope` validation, and `parse_nmap_xml` size limits.
5. **Local Binding & Sanitized Errors**: Bind Uvicorn to `127.0.0.1` by default, restrict CORS origins, and never leak stack traces or internal filesystem paths in HTTP responses.

---

## 12. Final M15.1–M15.5 Implementation Plan

| Stage | Scope & Objectives | Exact Planned Files | Reused Modules | Dependencies | Testing Requirements | Risks & Safeguards |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **M15.1: Backend Integration & Packaging** | Add `pyproject.toml`, SQLite repository, `BundleMerger`, `RiskScoringRunner`, and dual-mode `AssessmentOrchestrator`; verify Python 3.14.3 web wheel compatibility. | `pyproject.toml`, `src/attack_path_analyzer/app/{__init__,models,bundle_merger,risk_runner,orchestrator,repository}.py`, `tests/test_m15_{orchestrator,repository}.py` | M1–M14 (`pipeline`, `loader`, `security_*`, `discovery`, `host_assessment`, `vulnerability`, `attack_transitions`, `risk_scoring`, `remediation`, `reporting`) | Frozen M1–M14 | `test_m15_orchestrator.py`, `test_m15_repository.py`, plus all `1,289` existing tests | Python 3.14.3 wheel check; fallback to Python 3.12/3.13 `.venv` if needed. |
| **M15.2: FastAPI Backend & API** | Build FastAPI app, Pydantic v2 schemas, routers, background job runner, upload limits, `ENABLE_LIVE_COLLECTION` guard, and error mapping. | `requirements-web.txt`, `src/attack_path_analyzer/api/{__init__,config,main,schemas}.py`, `src/attack_path_analyzer/api/routers/{assessments,simulations,reports}.py`, `tests/test_m15_api.py` | `app.*`, `discovery.scope`, `remediation.{simulator,recommender,reporting}`, `reporting` | M15.1 | `test_m15_api.py` (`TestClient` for Mode A & B, `400`/`403`/`404`/`409`/`413`/`503` cases) | Ensure background tasks use thread-safe SQLite connections; sanitize error payloads. |
| **M15.3: React Frontend** | Scaffold Vite + React + TS + Tailwind + `@xyflow/react` + `dagre`; implement all 8 pages and typed API client against mock/schema contracts. | `frontend/package.json`, `frontend/tsconfig.json`, `frontend/vite.config.ts`, `frontend/src/{types/api.ts,api/client.ts}`, `frontend/src/pages/*.tsx`, `frontend/src/components/*.tsx` | OpenAPI contract from M15.2 | M15.2 (schema) | `tsc --noEmit`, `npm run build`, Vitest unit tests for scope validation, `RiskView` separation, and disclaimers | Pin React/`@xyflow/react` compatible versions; bound graph layout work with `dagre`. |
| **M15.4: Frontend-Backend Integration** | Connect frontend to live FastAPI via Vite proxy and optional static serving; wire async polling, topology, simulations, and report downloads. | `frontend/vite.config.ts`, `frontend/src/api/client.ts`, `src/attack_path_analyzer/api/main.py` | M15.2 API + M15.3 UI | M15.2, M15.3 | Live integration smoke tests across Mode A & Mode B | Handle polling timeouts, large JSON payloads, and `409` Mode A guards cleanly in UI. |
| **M15.5: E2E Testing & Verification** | Full API + SQLite + browser E2E verification, determinism checks, security boundary checks, and regression run of all 1,289+ tests. | `tests/test_m15_e2e.py`, `frontend/e2e/*.spec.ts` | Full stack | M15.4 | Python E2E + Playwright browser E2E + full `unittest` regression | Verify M1–M14 files untouched; verify `ENABLE_LIVE_COLLECTION=false` enforcement. |

---

## 13. Stage-Wise Acceptance Criteria

- **M15.1**: `pip install -e .` succeeds; `AssessmentOrchestrator` runs both `legacy_network` and `security_assessment` modes deterministically; SQLite persists and reloads assessments cleanly; all `1,289` existing tests pass.
- **M15.2**: All `/api/v1/*` endpoints pass `TestClient` suite; `ENABLE_LIVE_COLLECTION=false` blocks live adapters (`403`); `OutOfScopeTargetError` returns `400`; Mode A vs Mode B separation enforced (`409` on Mode B-only endpoints for Mode A assessments).
- **M15.3**: `tsc --noEmit` and `npm run build` succeed with zero errors; all 8 pages render; `UNVERIFIED` badges, `ACCEPTED` vs `POTENTIAL_UNVERIFIED` separation, and `SIMULATION_DISCLAIMER` are visibly enforced.
- **M15.4**: Complete user workflows (upload legacy JSON, upload bundle/Nmap XML, inspect topology/paths/risk, run simulation, compare before/after, export reports) work end-to-end against live FastAPI + SQLite.
- **M15.5**: All Python unit/integration/E2E tests and Playwright E2E tests pass; `git diff` confirms zero modifications to M1–M14 domain modules.

---

## 14. Final Unresolved Risks

- **Python 3.14.3 Binary Wheel Availability**: Prebuilt Windows wheels for `pydantic-core` / `fastapi` on Python `3.14.3` have not yet been tested at runtime (installation is deferred until M15.1/M15.2 per M15.0 restrictions). The documented Python 3.12/3.13 `.venv` fallback fully mitigates this risk.

---

## Final Decision

**APPROVED**
