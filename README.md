# Cybersecurity Attack-Path and Network Weakness Analyzer

## Overview

The **Cybersecurity Attack-Path and Network Weakness Analyzer** is an academic
and applied systems engineering project applying Discrete Mathematics (directed
graphs, multigraph projections, reachability, bounded simple-path enumeration,
cut/impact analysis, propositional Boolean constraints, and 3-valued Kleene
logic) to attack-path modeling, security assessment analysis, risk
prioritization, and hypothetical mitigation simulation.

Across **Milestones 1–15 (M1–M15)**, the repository provides:

- A frozen Python standard-library analytical core (`M1–M14`) covering graph
  modeling, traversal, critical-component analysis, conditional transitions,
  unified security domain records, scope-enforced discovery, read-only host
  assessment, offline-first CVE/KEV correlation, evidence-backed transition
  synthesis, risk scoring, and non-destructive mitigation simulation.
- A layered web application (`M15`) comprising an orchestration layer
  (`src/attack_path_analyzer/app/`), a FastAPI + Pydantic v2 REST API
  (`src/attack_path_analyzer/api/`), and a React + TypeScript + Vite +
  Tailwind CSS + `@xyflow/react` single-page frontend (`frontend/`).
- A standalone CLI and programmatic Python API (`main.py` and
  `src/attack_path_analyzer/`) supporting offline JSON networks and security
  assessment bundles.

## Discrete Mathematics Foundations

- **Directed graphs & multigraphs:** Adjacency-list `DirectedGraph` $G = (V, E)$
  for M1–M7 compatibility and lossless keyed `MultiDirectedGraph` for M8–M14
  parallel attack transitions, plus `HOST` / `SERVICE` `GraphProjection`
  reductions.
- **Graph traversal & reachability:** Deterministic BFS reachability, BFS
  shortest path, iterative DFS traversal, and resource-bounded simple-path
  enumeration (`max_paths`, `max_depth`) acknowledging `#P`-completeness and
  explicitly reporting truncation.
- **Critical-component analysis:** Measurable protected-target reachability
  reduction $I(v) = |B(G) \setminus B(G - v)|$ and $I(e) = |B(G) \setminus B(G - e)|$
  under single-component removal.
- **Boolean & 3-valued logic:** Safe AST-validated propositional conditions with
  closed-world evaluation (`M7`) and fail-closed 3-valued Kleene evaluation
  (`True`, `False`, `None`) across synthesis, baseline, and scenario stages
  (`M12`).
- **Pre/post-mitigation graph comparison:** Non-destructive baseline vs.
  mitigated reachability, path elimination/blocking, alternative-transition
  promotion, and risk-delta comparison (`M4`, `M14`).

## Technology Stack

| Layer | Technologies (Verified in Repository) |
|---|---|
| **Analytical Core (M1–M14)** | Python `>=3.10` (`3.14.3` verified), Python standard library only (`requirements.txt`) |
| **Backend API & Integration (M15)** | FastAPI `0.115.6`, Pydantic v2 `2.12.5`, Uvicorn `0.34.0`, `python-multipart` `0.0.20` (`pyproject.toml`, package version `0.15.2`) |
| **Frontend SPA (M15)** | React `18.3.1`, TypeScript `5.7.3`, Vite `6.0.7`, Tailwind CSS `3.4.17`, React Router `6.28.1`, `@xyflow/react` `12.3.5`, Recharts `2.15.0`, `lucide-react` `0.468.0` (`frontend/package.json`) |
| **Testing & Verification** | Python `unittest` (with `httpx` `0.28.1` for FastAPI `TestClient`), Vitest `2.1.8`, React Testing Library `16.1.0`, `jsdom` `25.0.1`, TypeScript `tsc --noEmit` |

## Project Status & Milestones (M1–M15)

**Status:** Milestones **M1–M15** (including **M15.5 Final Stabilization**) are
implemented and verified.

- **M1 — Graph Foundation:** Immutable `Node` and `Edge` models and
  adjacency-list `DirectedGraph` with strict validation and deterministic
  ordering (`models.py`, `graph.py`).
- **M2 — Traversal & Path Enumeration:** Deterministic BFS reachability, BFS
  shortest path, DFS traversal, and bounded simple attack-path enumeration with
  explicit truncation reporting (`traversal.py`).
- **M3 — Critical Component Analysis:** Critical-node and critical-edge impact
  analysis measuring lost protected-target reachability under candidate
  removal (`analysis.py`).
- **M4 — Graph Mitigation Analysis:** Defensive `MitigationScenario` modeling
  (`disabled_nodes`, `disabled_edges`) and baseline-versus-mitigated
  reachability and bounded path comparisons (`mitigation.py`).
- **M5 — Reporting Layer:** Deterministic plain-text and JSON `AnalysisReport`
  generation preserving `None` vs. empty semantics and accumulated warnings
  (`reporting.py`).
- **M6 — Offline Ingestion, Pipeline & CLI:** Schema-validated JSON loading,
  `run_analysis_pipeline`, and scriptable `main.py` CLI (`loader.py`,
  `pipeline.py`, `main.py`).
- **M7 — Modeled Weaknesses & Conditional Transitions:** Safe AST-based
  propositional transition conditions, closed-world context evaluation, Schema
  `1.1` conditional networks, and scenario metadata preservation
  (`conditions.py`).
- **M8 — Unified Security Domain & Projections:** Immutable security domain
  records (`Assessment`, `Asset`, `Host`, `Service`, `Observation`, `Evidence`,
  `Finding`, `AttackTransition`), deterministic `HOST`/`SERVICE`
  `GraphProjection`, transition-preserving `MultiDirectedGraph`, iterative DFS
  and simple-path enumeration, canonical sorted-key JSON serialization rejecting
  naive timestamps and prohibited secret fields, and
  `run_security_assessment_pipeline` (`security_models.py`,
  `security_serialization.py`, `graph_projection.py`, `multigraph.py`).
- **M9 — Scope-Enforced Network Discovery:** IP/CIDR `CollectionScope`
  allow/deny enforcement with no DNS resolution, Nmap XML parsing
  (`parse_nmap_xml`), offline `SimulatedDiscoveryAdapter`, conservative
  `SocketDiscoveryAdapter`, constrained `NmapDiscoveryAdapter`, and discovery
  bundle synthesis (`discovery/`).
- **M10 — Read-Only Host Assessment:** Immutable host inventory models,
  deterministic offline `SimulatedSystemAdapter`, and read-only
  `WindowsSystemAdapter` producing normalized observations and inventory
  entities without vulnerability detection or transition generation
  (`host_assessment/`).
- **M11 — Vulnerability Intelligence & Correlation:** Offline-first CPE
  normalization, version boundary evaluation, NVD/CISA KEV fixture and TLS API
  providers, transactional `SqliteVulnerabilityCache`, and contextual finding
  synthesis retaining `VerificationStatus.UNVERIFIED` (`vulnerability/`).
- **M12 — Attack Transition Builder & Path Tracing:** Integration of M9/M10/M11
  evidence with M8 projections; Class 1–4 reachability classification,
  fail-closed 3-valued Kleene condition evaluation across three lifecycle
  stages, runtime-immutable `TraceableAttackPath` and `PathTracer` preserving
  `path_verified=False`, and canonical bundle export (`attack_transitions/`).
- **M13 — Risk Scoring & Prioritization:** Translation of M8–M12 artifacts into
  technical and business risk scores across seven mutually exclusive lifecycle
  views (`accepted`, `potential_unverified`, `potential_incomplete`,
  `structural`, `blocked`, `scenario`, `rejected`) under `m13-v2` Revision 7
  semantics, with route isolation, bottleneck aggregation, observation
  freshness/conflict resolution, and coverage evaluation (`risk_scoring/`).
  - *Historical M13 verification record:* `108` M13 tests and `1,233` total
    full-suite tests passing at M13 sign-off (see
    [docs/M13_FINAL_VERIFICATION_REPORT.md](docs/M13_FINAL_VERIFICATION_REPORT.md)).
- **M14 — Defensive Remediation Analysis & Mitigation Simulation:**
  Non-destructive what-if mitigation simulation across five domain action types
  (`firewall_block`, `patch_finding`, `disable_service`, `isolate_asset`,
  `condition_override`), mitigated `GraphProjection` reconstruction and
  `PathTracer` re-tracing (including promoted alternative transitions and
  separately tracked newly discovered paths), authoritative M13 `m13-v2`
  re-scoring, protected-target reachability classification (`still_reachable`,
  `no_longer_reachable`, `reachability_unknown` when enumeration is incomplete),
  deterministic multi-key `recommend_remediations` ranking, and canonical
  JSON/plain-text mitigation reporting (`remediation/`).
- **M15 — Application Integration, Web API, React UI & Stabilization:**
  - **M15.1 (Integration & Packaging):** Root `pyproject.toml` and `app/` layer
    (`AssessmentOrchestrator`, `BundleMerger`, `RiskScoringRunner`) unifying
    dual-mode workflows over the unmodified M1–M14 core.
  - **M15.2 (FastAPI Backend):** `/api/v1` REST API (`api/`) with Pydantic v2
    contracts, health endpoint, multipart `.xml` upload handling, server-side
    `APA_ENABLE_LIVE_COLLECTION` gate, structured JSON error envelopes, and
    process-local in-memory `AssessmentService`.
  - **M15.3 (React Frontend):** Vite + React + TypeScript + Tailwind CSS SPA
    (`frontend/`) featuring Dashboard, New Assessment wizard, `@xyflow/react`
    interactive Topology canvas, Attack-Path Explorer, Findings, Risk Analysis
    (with separated `ACCEPTED` and `POTENTIAL_UNVERIFIED` panels and Recharts
    charting), Mitigation Simulator, Recommendations, and Report Export.
  - **M15.4 (Frontend–Backend Integration):** CORS configuration, strict
    upload type/empty/size validation (`415`/`400`/`413`), client-side timeout
    and error recovery, and aligned path/simulation payloads.
  - **M15.5 (Final Stabilization):** Resolved 8 integration defects across
    `app/`, `api/`, and `frontend/` and verified end-to-end workflows in headless
    Chrome over CDP.
  - *Latest verified test counts (M15.5):* **1,314 passed** Python `unittest`
    tests (0 failed, 0 errors, 0 skipped), **12 passed** frontend Vitest tests
    across 5 test files (run with the external Rollup WASM preload on a
    policy-restricted Windows host), **0 errors** on TypeScript
    `tsc --noEmit`, and **9/9** live browser E2E workflows passed (see
    [docs/M15_5_FINAL_STABILIZATION_REPORT.md](docs/M15_5_FINAL_STABILIZATION_REPORT.md)).

## Application Architecture & Modes

```text
React + TypeScript + Vite + Tailwind + @xyflow/react (frontend/)
                         │  HTTP / JSON (/api/v1)
FastAPI + Pydantic v2 + Uvicorn (src/attack_path_analyzer/api/)
                         │  In-memory AssessmentService + APA_ENABLE_LIVE_COLLECTION gate
Application Integration Layer (src/attack_path_analyzer/app/)
  ├─ AssessmentOrchestrator (routes legacy_network vs. security_assessment)
  ├─ BundleMerger (unifies M9 discovery + M10 host bundles)
  └─ RiskScoringRunner (orchestrates M13 scoring & summary)
                         │
Frozen M1–M14 Core (src/attack_path_analyzer/)
```

The application separates two distinct assessment modes (`assessment_mode`):

1. **`legacy_network` (M1–M7):** Accepts Schema `1.0` or `1.1` network JSON
   (`examples/enterprise_network.json`, `examples/conditional_network.json`).
   Provides topology visualization, simple and shortest paths, M3 critical
   nodes and edges, M4 node/edge mitigation simulation, and M5 `AnalysisReport`
   export (`verification_status="not_verified"`). Security-only endpoints
   (`/findings`, `/risk-summary`, `/recommendations`) and M14 domain actions are
   explicitly rejected with HTTP `409 Conflict`.
2. **`security_assessment` (M8–M14):** Accepts canonical M8–M12 `bundle_json`,
   uploaded Nmap XML artifacts (with authorized `CollectionScope`), simulated
   discovery/host fixtures, or gated live collection. Executes M9/M10 bundle
   merging, M11 vulnerability correlation, M12 transition synthesis and path
   tracing, M1–M8 pipeline reporting, M13 risk scoring (`ACCEPTED` strictly
   separated from `POTENTIAL_UNVERIFIED`), and M14 recommendations and
   what-if mitigation simulations.

## Safety Boundaries & Scope Controls

The system enforces strict boundaries across every stage of collection,
analysis, and simulation:

- **Offline Nmap XML ingestion:** Uploaded `.xml` artifacts (via API multipart
  upload or CLI/pipeline fixtures) are size-bounded (`APA_MAX_UPLOAD_BYTES`,
  default `10485760` bytes), validated against `CollectionScope`, parsed without
  network access, and tagged `data_origin="uploaded"`.
- **Controlled live network discovery (disabled by default):** Live discovery
  (`NmapDiscoveryAdapter`, `SocketDiscoveryAdapter`) is disabled by default via
  `APA_ENABLE_LIVE_COLLECTION=false`. Enabling it requires explicit server-side
  environment configuration **and** an authorized literal IP/CIDR
  `CollectionScope` (no DNS resolution; exclusions evaluated before
  inclusions). Frontend requests specifying `live_collection: true` while
  disabled are rejected with HTTP `403`.
- **Read-only host assessment:** `SimulatedSystemAdapter` replays offline JSON
  fixtures. `WindowsSystemAdapter` (also gated behind
  `APA_ENABLE_LIVE_COLLECTION=true` in the API) uses read-only Windows IP
  Helper, Registry (`KEY_READ`), and Service Control Manager query APIs; it does
  not modify system state or collect credentials, environment variables, process
  command lines, or personal files.
- **No arbitrary command execution:** `NmapDiscoveryAdapter` invokes `nmap`
  with `shell=False` and fixed flags (`-n`, `-oX -`, `--host-timeout`, `-sT`/
  `-sU`, `-p`) over `CollectionScope`-validated literal IP addresses only. User
  input never reaches a shell or `os.system`.
- **Vulnerability intelligence & correlation:** M11 correlates software/service
  observations against offline NVD/CISA KEV fixtures, an optional local
  `SqliteVulnerabilityCache`, or TLS-only NVD/CISA KEV endpoints without
  hardcoding or logging API keys. Synthesized findings retain
  `VerificationStatus.UNVERIFIED`.
- **Attack-path analysis:** M12 preserves the `path_verified=False` invariant
  across traced paths, preventing unverified paths from qualifying as
  `RiskView.ACCEPTED` in M13. Absence of a modeled or enumerated path is not
  proof of real-world security, particularly when enumeration is truncated.
- **Hypothetical mitigation simulation:** Both M4 and M14 simulations operate
  strictly in memory and never modify real host, firewall, or service
  configurations. M14 simulations retain `VerificationStatus.UNVERIFIED` and
  always carry the exact disclaimer:

  > `Simulated mitigation analysis only; no real system configuration was changed or verified.`

  The application does not automatically remediate vulnerabilities, execute
  exploits, or prove that a real network is secure.

## Known Architectural Limitations

- **Process-local in-memory state:** `AssessmentService` stores assessments and
  simulations in process-local Python dictionaries (`_records` and
  `_simulations`). There is no database persistence for assessments or
  simulations (M11's `SqliteVulnerabilityCache` is a separate domain CVE/KEV
  cache, not API assessment persistence).
- **State lost on restart:** Stopping or restarting the FastAPI/Uvicorn process
  clears all stored assessments and simulations; subsequent requests for prior
  IDs return HTTP `404`.
- **Single-worker only:** Multi-worker Uvicorn deployment (`--workers > 1`) is
  unsupported because in-memory state is not shared across worker processes.
- **Live collection disabled by default:** `APA_ENABLE_LIVE_COLLECTION` defaults
  to `false`; live scanning is blocked unless explicitly enabled on the server.
- **Model- and evidence-dependent output:** All reachability, risk, and
  mitigation outputs depend strictly on the supplied network models, discovery
  observations, and vulnerability intelligence. In particular, `firewall_block`
  simulations only affect transitions whose condition models `firewall_blocked`;
  conditionless `modeled_reachability` edges are unaffected unless given an
  explicit `condition` or targeted via `isolate_asset`.
  artifacts, host observations, and advisory records. The application has no
  authentication/user-management layer and is intended for local academic
  evaluation and controlled demonstration rather than production deployment.

## Installation & Running

The authoritative setup and troubleshooting instructions are in
[docs/INSTALLATION_AND_EXECUTION_GUIDE.md](docs/INSTALLATION_AND_EXECUTION_GUIDE.md).

### 1. Backend Setup & Startup (Windows PowerShell)

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e . --no-build-isolation
```

**For development and testing:** Use the following command instead of the
previous installation command if you also need to run the Python test suite.
It installs the optional test dependencies, including `httpx`:

```powershell
python -m pip install -e ".[test]" --no-build-isolation

To refresh the editable install without network access when dependencies are
already present in `.venv`:

```powershell
.\.venv\Scripts\python.exe -m pip install -e . --no-deps --no-build-isolation
```

Start the FastAPI backend with a single worker process:

```powershell
.\.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --host 127.0.0.1 --port 8000
```

To run in **demo mode** with explicit offline synthetic vulnerability fixtures (matching `01_clean_small_office.xml`, `03_vulnerable_lab.xml`, and `05_industrial_it_ot_network.xml`):

```powershell
$env:APA_VULN_FIXTURES_DIR = "tests\fixtures\vulnerability"
.\.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --host 127.0.0.1 --port 8000
```

To run with a **local NVD SQLite cache** instead of synthetic fixtures:

```powershell
Remove-Item Env:APA_VULN_FIXTURES_DIR -ErrorAction SilentlyContinue
$env:APA_VULN_CACHE_PATH = ".\vuln_cache.sqlite"
$env:NVD_API_KEY = "<your-nvd-api-key>"  # optional
.\.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --host 127.0.0.1 --port 8000
```

Verify the health endpoint (interactive OpenAPI docs are at `http://127.0.0.1:8000/docs`):

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/health
```

### 2. Frontend Setup & Startup

In a second terminal inside `frontend/`:

```powershell
cd frontend
npm ci
copy .env.example .env
npm run dev
```

Open the application in your browser at `http://localhost:5173` (or
`http://127.0.0.1:5173`, matching Vite's console output).

### 3. Environment Configuration

Backend defaults (`src/attack_path_analyzer/api/config.py`):

| Variable | Default | Purpose |
|---|---|---|
| `APA_ENABLE_LIVE_COLLECTION` | `false` | Server-side gate for live M9/M10 collectors. Cannot be overridden by frontend requests. |
| `APA_MAX_UPLOAD_BYTES` | `10485760` (10 MiB) | Maximum Nmap XML upload size (HTTP `413` if exceeded). |
| `APA_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated CORS origin allow-list. |
| `APA_VULN_CACHE_PATH` | *(unset)* | Optional path to a local M11 `SqliteVulnerabilityCache` database for real/cached NVD intelligence. |
| `APA_VULN_FIXTURES_DIR` | *(unset)* | Optional directory containing explicit offline NVD/CISA KEV JSON fixtures (e.g. `tests/fixtures/vulnerability`) for deterministic demo mode. |
| `NVD_API_KEY` | *(unset)* | Optional NVD API 2.0 key passed to `VulnerabilityConfig` (never logged or exposed by `/health`). |

Frontend (`frontend/.env.example`):

```ini
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1
```

### 4. Running Tests & Checks

Python test suite and static checks (from repository root):

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
.\.venv\Scripts\python.exe -m compileall -q src tests main.py
.\.venv\Scripts\python.exe -m pip check
```

Frontend type-checking, unit tests, and production build (from `frontend/`):

```powershell
cd frontend
npm run typecheck
npm test
npm run build
```

> **Windows host policy note:** On managed Windows hosts where Application
> Control blocks native `.node` binaries (`@rollup/rollup-win32-x64-msvc`),
> `npm run typecheck` runs normally while `npm run dev`, `npm test`, and
> `npm run build` require either an unblocked host or the external temporary
> `@rollup/wasm-node` preload workaround documented in
> [docs/INSTALLATION_AND_EXECUTION_GUIDE.md](docs/INSTALLATION_AND_EXECUTION_GUIDE.md).

## Command-Line Interface (CLI)

The M1–M7 CLI (`main.py`) remains supported for offline demonstrations and JSON
network analysis:

```bash
# Run the built-in 6-node demonstration network
python main.py

# Analyze an offline JSON network and emit a plain-text report
python main.py -i examples/enterprise_network.json -f text

# Analyze a conditional network using document-level context
python main.py -i examples/conditional_network.json -f text

# Override context on the CLI with specific active conditions
python main.py -i examples/conditional_network.json -f text -c vpn_access db_credentials

# Explicitly clear all context (only unconditional transitions passable)
python main.py -i examples/conditional_network.json -f json -c

# Analyze a network and emit strictly pure JSON directly to stdout
python main.py -i examples/enterprise_network.json -f json

# Redirect pure JSON report to a file
python main.py -i examples/enterprise_network.json -f json -o report.json

# Constrain path enumeration with global limits
python main.py -i examples/enterprise_network.json --max-paths 50 --max-depth 4
```

## Programmatic API Usage

Analyze an offline network document programmatically:

```python
from src.attack_path_analyzer import (
    AnalysisConfiguration,
    load_network_from_json,
    render_json_report,
    render_text_report,
    run_analysis_pipeline,
)

# Load network topology, scenario, and metadata
graph, scenario, metadata = load_network_from_json("examples/enterprise_network.json")

# Configure analysis limits
config = AnalysisConfiguration(max_paths=100, max_depth=5)

# Execute the complete analysis pipeline
report = run_analysis_pipeline(
    graph=graph,
    scenario=scenario,
    config=config,
    metadata=metadata,
)

# Render results
print(render_text_report(report))
json_output = render_json_report(report)
```

### Reporting API (Low-Level)

Generate and render a complete analysis report from pre-computed M1–M4 results:

```python
import json
from src.attack_path_analyzer import (
    build_analysis_report,
    render_json_report,
    render_text_report,
)

report = build_analysis_report(
    graph,
    baseline_reachable_targets=reachable_targets,
    path_enumeration=enumeration,
    critical_node_analysis=critical_nodes,
    critical_edge_analysis=critical_edges,
    mitigation_comparison=comparison,
)

print(render_text_report(report))   # human-readable plain text
json_str = render_json_report(report)
json.loads(json_str)               # verify: parses successfully
```

Canonical M8 records can also be serialized and projected independently:

```python
from src.attack_path_analyzer import (
    canonical_json,
    run_security_assessment_pipeline,
    serialize_assessment_bundle,
)

bundle = serialize_assessment_bundle(assessment, assets=assets, hosts=hosts)
json_text = canonical_json(bundle)  # deterministic, sorted-key JSON
result = run_security_assessment_pipeline(
    assessment, assets=assets, hosts=hosts, services=services,
)
simple_graph = result.projection.graph
lossless_graph = result.multigraph
```

Serialization rejects naive timestamps and prohibited secret fields. Input,
domain, and report schema versions are retained independently, and legacy
offline network documents (`1.0` and `1.1`) remain supported.

## Documentation

- **Specification & Proposal:** [PROJECT_SPEC.md](PROJECT_SPEC.md), [PROJECT_PROPOSAL.md](PROJECT_PROPOSAL.md)
- **Installation & Execution:** [docs/INSTALLATION_AND_EXECUTION_GUIDE.md](docs/INSTALLATION_AND_EXECUTION_GUIDE.md)
- **API & Frontend Guides:** [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md), [docs/FRONTEND_DOCUMENTATION.md](docs/FRONTEND_DOCUMENTATION.md)
- **Algorithms & Graph Design:** [docs/algorithms.md](docs/algorithms.md), [docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md](docs/ARCHITECTURE_REVIEW_AND_M8_SPECIFICATION.md)
- **M15 Integration & Stabilization Reports:**
  - [docs/M15_5_FINAL_STABILIZATION_REPORT.md](docs/M15_5_FINAL_STABILIZATION_REPORT.md) (authoritative post-stabilization summary)
  - [docs/M15_4_INTEGRATION_REPORT.md](docs/M15_4_INTEGRATION_REPORT.md)
  - [docs/M15_FINAL_ARCHITECTURE.md](docs/M15_FINAL_ARCHITECTURE.md) (pre-implementation M15.0 architecture draft)
- **Milestone Verification & Architecture Reports (M1–M14):**
  - M1–M7: [docs/M1_M7_COMPREHENSIVE_AUDIT.md](docs/M1_M7_COMPREHENSIVE_AUDIT.md)
  - M9: [docs/M9_FINAL_VERIFICATION_REPORT.md](docs/M9_FINAL_VERIFICATION_REPORT.md)
  - M10: [docs/M10_FINAL_VERIFICATION_REPORT.md](docs/M10_FINAL_VERIFICATION_REPORT.md)
  - M11: [docs/M11_FINAL_CORRECTION_REPORT.md](docs/M11_FINAL_CORRECTION_REPORT.md)
  - M12: [docs/M12_FINAL_VERIFICATION_REPORT.md](docs/M12_FINAL_VERIFICATION_REPORT.md)
  - M13: [docs/M13_IMPLEMENTATION_REPORT.md](docs/M13_IMPLEMENTATION_REPORT.md), [docs/M13_CORRECTION_REPORT.md](docs/M13_CORRECTION_REPORT.md), [docs/M13_FINAL_VERIFICATION_REPORT.md](docs/M13_FINAL_VERIFICATION_REPORT.md), [docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md](docs/M13_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md), [docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md](docs/M13_PATH_VIEW_SPECIFICATION_REVISION.md)
  - M14: [docs/M14_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md](docs/M14_ARCHITECTURE_AND_IMPLEMENTATION_PLAN.md)

## Contributors

Add the names of all four team members here.
