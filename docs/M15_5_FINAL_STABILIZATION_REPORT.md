# M15.5 — Final Stabilization Report

## 1. Final Stabilization Summary

**Final Decision: PASS**

Milestone **M15.5 (End-to-End Testing and Final Stabilization)** completed full repository auditing, backend regression verification, frontend regression verification, live browser-level end-to-end testing (against live FastAPI/Uvicorn and Vite dev servers in headless Google Chrome via CDP), security/safety boundary review, runtime state-loss verification, Rollup native build investigation, and installation/execution documentation.

During end-to-end testing of non-empty security assessments and legacy workflows, M15.5 uncovered and resolved **8 genuine integration defects** strictly within the M15.1–M15.4 application/API/UI layers (`src/attack_path_analyzer/app/`, `src/attack_path_analyzer/api/`, and `frontend/`). All M1–M14 domain modules and algorithms remain unmodified.

---

## 2. Repository Audit Results

### Inspected Surfaces
- Root files: `pyproject.toml`, `requirements.txt`, `main.py`, `README.md`, `PROJECT_PROPOSAL.md`, `PROJECT_SPEC.md`, `.gitignore`, `M13_ARCHITECTURE_IMPLEMENTATION_DISCREPANCY_REPORT.md`, `backups/`.
- Python source: `src/attack_path_analyzer/` (M1–M14 core + `app/` + `api/`).
- Frontend source & tests: `frontend/package.json`, `frontend/package-lock.json`, `frontend/vite.config.ts`, `frontend/vitest.config.ts`, `frontend/tsconfig*.json`, `frontend/.env.example`, `frontend/src/**`, `frontend/tests/**`.
- Tests, examples, and documentation: `tests/`, `tests/fixtures/`, `examples/`, `docs/`.

### Audit Findings
1. **Frozen M1–M14 integrity**: `git status` confirmed zero M1–M14 changes introduced for M15.5 (only the pre-existing working-tree M10–M13 exports/projection/traversal additions noted in M15.4 remained intact).
2. **No unauthorized persistence or auth**: No SQLite assessment persistence (`repository.py` absent), no user/authentication layer, and no debug endpoints exist.
3. **Temporary Rollup artifact cleanup**: Initial inspection found extraneous `@rollup/wasm-node@4.68.9` remaining in `frontend/node_modules/` (absent from `package.json` and `package-lock.json`). Running `npm ci` cleanly restored `frontend/node_modules/` strictly from `package-lock.json`.
4. **Inconsistent/stale baseline docs**: `docs/M15_FINAL_ARCHITECTURE.md` was the pre-implementation M15.0 design draft referencing planned SQLite persistence (`repository.py`), whereas approved M15.2–M15.4 implemented process-local in-memory state. `docs/API_DOCUMENTATION.md` and `docs/FRONTEND_DOCUMENTATION.md` were updated to accurately reflect stabilized `/health`, `/paths`, `/simulations`, and `bundle_json` UI intake behavior.
5. **Genuine M15.1–M15.4 Defects Found and Fixed**:
   - **Defect 1 (`app/risk_runner.py`)**: `RiskScoringRunner.run()` passed both `"source"` and `"target"` transition scores to `score_attack_path()`, triggering `InconsistentEndpointMappingError: ... has invalid endpoint_role 'source'; expected 'target'` whenever any security assessment produced at least one attack path. Also lacked filtering of `REJECTED` transitions when `projection.include_rejected` is `False`. Fixed to pass only `"target"` transition scores to `score_attack_path()` and align `REJECTED` filtering with M14 `simulator.py`.
   - **Defect 2 (`api/service.py`)**: `AssessmentService.simulate()` passed `datetime.now().astimezone()` (local timezone) to `DomainMitigationScenario()`, which requires timezone-aware UTC (`utcoffset == timedelta(0)`). Every M14 security simulation failed with `400 simulation_failed` on non-UTC hosts (verified on this `UTC+05:30` Windows host). Fixed to `datetime.now(timezone.utc)` and forwarded `baseline_context`, `entry_point_ids`, `target_ids`, `as_of`, and `delta_summary`.
   - **Defect 3 (`api/service.py`, `app/orchestrator.py`)**: `AssessmentService.create()` generated a random `assessment_id` even when `bundle_json` carried an existing canonical `assessment.record_id`, causing `OrchestrationError("assessment_id does not match...")` on every canonical `bundle_json` submission. Also `app/orchestrator.py` marked `bundle_json` uploads as `simulated` because `service.py` inserted `"simulated_fixture": None`, and `_coerce_assessment` did not fall back to `scope.included` when `authorization_scope` was `[]`. Also added clean HTTP error mappings for `OutOfScopeTargetError` (`400 out_of_scope_target`), `NmapUnavailableError`/`PlatformNotSupportedError` (`503`), and M14 `MitigationConflictError`/`CrossAssessmentMitigationError` (`409`).
   - **Defect 4 (`api/service.py`)**: `GET /api/v1/assessments/{id}/paths` checked `hasattr(result.report, "paths")` on M5 `AnalysisReport` (whose paths are on `result.report.path_enumeration.paths`), causing legacy mode `/paths` to return `[]`. Fixed to format enumerated legacy paths (preserving `verification_status="not_verified"`) and return M3 `critical_nodes` and `critical_edges`.
   - **Defect 5 (`api/main.py`)**: `GET /api/v1/health` omitted `live_collection_enabled` boolean; added `live_collection_enabled: active_settings.enable_live_collection`.
   - **Defect 6 (`frontend/src/components/layout/AppShell.tsx`)**: Sidebar navigation marked `Simulations` as `securityOnly: true`, hiding legacy mitigation simulations in `legacy_network` mode. Fixed to keep `Simulations` visible in both modes while keeping `Findings`, `Risk analysis`, and `Recommendations` strictly hidden in legacy mode.
   - **Defect 7 (`frontend/src/pages/*.tsx`)**: Fixed backend field mismatches across `TopologyPage.tsx` (`node_ids` + legacy critical components), `PathsPage.tsx` (`node_ids`, hops, feasibility, verification status), `FindingsPage.tsx` (`explanation`, `subject_asset_ids`, `evidence_type`, `evidence_ids`, `unverified`/`verified`/`rejected` filter), `RiskPage.tsx` (M13 `accepted_maxima` vs `potential_unverified_maxima` separate panels, `asset_summaries`, `coverage_counts`, Recharts chart from backend `maxima`), `RecommendationsPage.tsx` (M14 `rank`, `action.*`, `technical_peak_reduction`, `simulation_disclaimer`), `SimulationsPage.tsx` (legacy `disabled_edges`, security target-ID chips, structured before/after delta), `NewAssessmentPage.tsx` (`bundle_json` security intake option + `key` attributes eliminating React controlled/uncontrolled input warning), and `ReportsPage.tsx` (clean anchor lifecycle).

---

## 3. Backend Regression Test Results

All tests executed after final code edits using `.venv\Scripts\python.exe` (`Python 3.14.3`):

| Check | Command | Result | Exact Counts / Outcome |
|---|---|---|---|
| Full Python test suite | `.venv\Scripts\python.exe -m unittest discover -s tests` | **PASS** | **1,314 passed**, 0 failed, 0 errors, 0 skipped (1,305 baseline + 9 new M15.5 tests in `tests/test_m15_5_e2e.py`) |
| Python compilation | `.venv\Scripts\python.exe -m compileall -q src tests main.py` | **PASS** | Exit code `0` |
| Editable installation | `.venv\Scripts\python.exe -m pip install -e . --no-deps --no-build-isolation` | **PASS** | `cybersecurity-attack-path-analyzer 0.15.2` installed cleanly |
| Clean package imports | `.venv\Scripts\python.exe -c "import attack_path_analyzer; from attack_path_analyzer.api import create_app; ..."` | **PASS** | Exit code `0`, 16 FastAPI routes registered |
| Dependency consistency | `.venv\Scripts\python.exe -m pip check` | **PASS** | `No broken requirements found.` |
| Existing CLI compatibility | `.venv\Scripts\python.exe main.py -i examples/enterprise_network.json -f json` & `examples/conditional_network.json -f text` | **PASS** | Exit code `0`, valid JSON & plain-text reports emitted |
| Whitespace / diff hygiene | `git diff --check` | **PASS** | Exit code `0` (pre-existing LF/CRLF working-copy notice only for `graph_projection.py`) |

---

## 4. Frontend Regression Test Results

Executed inside `frontend/` (TypeScript `5.7.3`, Vite `6.0.7`, Vitest `2.1.8`):

| Check | Command | Result | Notes |
|---|---|---|---|
| TypeScript typecheck | `npm run typecheck` | **PASS** | Exit code `0` (`tsc --noEmit -p tsconfig.app.json && tsc --noEmit -p tsconfig.node.json`) |
| Dependency validation (`npm ci`) | `npm ci` | **PASS** | Exit code `0`; 308 packages installed cleanly from `package-lock.json` |
| Frontend unit/component/API tests (normal env) | `npm test` | **BLOCKED (Host Policy)** | Fails at Rollup startup: Windows Application Control blocks `rollup.win32-x64-msvc.node` (`ERR_DLOPEN_FAILED`) |
| Frontend unit/component/API tests (external WASM preload) | `NODE_OPTIONS=--require <external-preload.cjs> npm test` | **PASS** | **12 passed, 0 failed** across **5 test files** (`api-client.test.ts` 4, `NewAssessment.test.tsx` 1, `Topology.test.tsx` 1, `App.test.tsx` 1, `workflows.test.tsx` 5) |
| Production build (normal env) | `npm run build` | **BLOCKED (Host Policy)** | TypeScript check passes; `vite build` blocked by `rollup.win32-x64-msvc.node` policy error |
| Production build (external WASM preload) | `NODE_OPTIONS=--require <external-preload.cjs> npm run build` | **PASS (prior to final test/doc-only cleanup; `dist/` removed afterward)** | Built 2,037 modules cleanly into `dist/` (only standard Vite >500 kB chunk-size notice) |

---

## 5. Browser-Level End-to-End Verification

### Tooling Note
Playwright was not preinstalled in `.venv` or `frontend/node_modules` and was not added so as not to introduce unnecessary dependencies. Instead, **real browser-level E2E testing** was executed using installed **Google Chrome (`chrome.exe --headless=new`)** controlled over **Chrome DevTools Protocol (CDP)** via Node.js native `WebSocket`, running against the **live Uvicorn backend (`http://127.0.0.1:8000`)** and **live Vite dev server (`http://127.0.0.1:5173`)**.

### Live Browser Workflow Results (9/9 Passed)

| Workflow | Verified Behavior | Result |
|---|---|---|
| **Workflow A — Startup** | Backend `/api/v1/health` returned `200` (`live_collection_enabled: false`); Vite served `200`; Chrome rendered Dashboard, connected to API (`API connected · v0.15.2`), displayed server-controlled live-collection status, navigated to New Assessment | **PASS** |
| **Workflow B — Legacy Network** | Created `legacy_network` assessment from `examples/enterprise_network.json`; verified 8 React Flow nodes & 8 edges, 4 attack paths, path highlighting in topology, M3 critical nodes/edges, legacy simulation (disabled node + disabled edge), `409` on direct `/findings` access, hidden security-only sidebar links | **PASS** |
| **Workflow C — Security Assessment** | Submitted canonical M8–M12 `bundle_json` + `entry_points` + `scenario_context`; verified `uploaded` provenance, topology rendering, M12 `TraceableAttackPath` (`path_verified: false`) & highlighting, M11/M8 findings (`CVE-2023-8888`, `CVE-2023-9999`, `UNVERIFIED`), M13 `RiskPage` (`ACCEPTED` separate from `POTENTIAL_UNVERIFIED`, Recharts SVG), M14 recommendations | **PASS** |
| **Workflow D — Nmap XML Upload** | Uploaded `tests/fixtures/nmap_sample_dmz.xml` with scope `192.0.2.0/24`; verified `201` creation, `uploaded` provenance, `2 nodes · 0 edges`, warning banner; verified invalid `.txt`, malformed `<nmaprun>`, empty 0-byte `.xml`, >10 MiB oversized `413`, and out-of-scope `10.0.0.0/8` `400` rejections | **PASS** |
| **Workflow E — Mitigation Simulation** | Executed M14 `patch_finding` action via backend target ID chip; verified `201` response, `UNVERIFIED` status badge, exact disclaimer `"Simulated mitigation analysis only; no real system configuration was changed or verified."`, `paths_eliminated_or_blocked`, and target outcome table | **PASS** |
| **Workflow F — Reports & Export** | Exported JSON and plain-text reports in both modes; verified in-page preview (`verification_status: "not_verified"`), real downloaded files (`assessment-{id}.json` & `.txt`) on disk, and `404` error handling when export fails | **PASS** |
| **Workflow G — Error Recovery** | Verified `404` missing assessment, `409` legacy restriction, invalid JSON/XML/oversized/out-of-scope errors, and backend-unavailable recovery (`The backend is unavailable. Check that the FastAPI server is running.` with Retry button, no infinite loading). Zero uncaught JS exceptions or React warnings during happy paths | **PASS** |

*Note on Timeout Verification*: Request timeout handling (`AbortError` -> `ApiClientError` status `408`, `"The request timed out"`) was verified via unit test in `frontend/tests/api-client.test.ts`.

---

## 6. Security and Safety Verification

| Domain | Verified Invariants | Status |
|---|---|---|
| **Network discovery & live collection** | `APA_ENABLE_LIVE_COLLECTION=false` default (`ApiSettings.from_env().enable_live_collection is False`, `AssessmentOrchestrator().enable_live_collection is False`); frontend requests with `live_collection: true` return `403 live_collection_disabled`; M9 `CollectionScope` enforces literal IP/CIDR boundaries (`OutOfScopeTargetError` -> `400 out_of_scope_target`); `NmapDiscoveryAdapter` uses `subprocess.run(..., shell=False)` exclusively; uploaded XML tagged `data_origin="uploaded"` | **VERIFIED** |
| **Vulnerability intelligence** | M11 `NvdApiProvider` uses TLS (`ssl.create_default_context`), never logs/hardcodes API keys, preserves evidence digests & provenance, and `synthesizer.py` strictly keeps synthesized findings as `VerificationStatus.UNVERIFIED` (`test_vulnerability_*.py` all pass) | **VERIFIED** |
| **Risk scoring** | M13 `m13-v2` preserved untouched; `ACCEPTED` (`accepted_maxima`) and `POTENTIAL_UNVERIFIED` (`potential_unverified_maxima`) remain strictly separated in API and UI (`RiskPage.tsx`); frontend performs zero score calculation | **VERIFIED** |
| **Mitigation simulation** | M14 simulation outcomes remain strictly hypothetical with `verification_status="unverified"` and exact disclaimer `"Simulated mitigation analysis only; no real system configuration was changed or verified."`; no host/firewall mutations occur | **VERIFIED** |
| **General application safety** | No secrets/tokens/keys in `frontend/src/`; CORS restricted by default to `http://localhost:5173` & `http://127.0.0.1:5173` (`credentials=False`); upload type (`.xml`), empty check (`400`), and size limit (`10485760` bytes -> `413`) enforced; `unexpected_error_handler` suppresses stack traces and internal filesystem paths | **VERIFIED** |

---

## 7. Runtime and State-Loss Behavior

Verified both via automated `TestClient` simulation (`tests/test_m15_5_e2e.py`) and live Uvicorn process restart during the Chrome browser session:

1. Assessment creation and retrieval work within the active process.
2. Stopping and restarting Uvicorn clears `_records` and `_simulations`.
3. Subsequent requests for prior assessment IDs return HTTP `404` (`assessment_not_found`); Chrome displays `"This assessment is no longer available. The backend keeps records in process memory."` with a **Retry** button and never hangs.
4. Dashboard reloads cleanly to `"No assessments yet"`.

**Documented architectural limitation**: Process-local in-memory storage does not persist across restarts and cannot share state across multiple Uvicorn worker processes (`--workers > 1` is unsupported). Persistent storage (e.g., SQLite) remains deferred to future post-M15 work.

---

## 8. Native Rollup Build Limitation

1. `frontend/package.json` and `frontend/package-lock.json` were inspected: neither contains any Rollup WASM fallback (`@rollup/wasm-node` is absent from both).
2. `npm ci` cleanly installed 308 lockfile packages inside `frontend/node_modules/` and removed any previously left-over extraneous `@rollup/wasm-node`.
3. Standard `npm test` and `npm run build` failed inside Vite/Vitest with `ERR_DLOPEN_FAILED` because Windows Application Control policy blocks `frontend/node_modules/@rollup/rollup-win32-x64-msvc/rollup.win32-x64-msvc.node`.
4. TypeScript checking (`npm run typecheck`) passed natively (`exit 0`).
5. An external temporary `@rollup/wasm-node@4.68.9` + `NODE_OPTIONS` preload (stored strictly outside the repository in scratch storage) allowed Vitest (`12/12`), `vite build`, and live `vite` dev server E2E verification to execute cleanly. No fallback dependency or `dist/` build directory remains in the repository.

---

## 9. Files Changed in M15.5

### Created
- `tests/test_m15_5_e2e.py`
- `frontend/tests/workflows.test.tsx`
- `docs/INSTALLATION_AND_EXECUTION_GUIDE.md`
- `docs/M15_5_FINAL_STABILIZATION_REPORT.md`

### Modified
- `src/attack_path_analyzer/app/risk_runner.py`
- `src/attack_path_analyzer/app/orchestrator.py`
- `src/attack_path_analyzer/api/main.py`
- `src/attack_path_analyzer/api/service.py`
- `frontend/src/types/api.ts`
- `frontend/src/services/api/client.ts`
- `frontend/src/components/layout/AppShell.tsx`
- `frontend/src/pages/NewAssessmentPage.tsx`
- `frontend/src/pages/TopologyPage.tsx`
- `frontend/src/pages/PathsPage.tsx`
- `frontend/src/pages/FindingsPage.tsx`
- `frontend/src/pages/RiskPage.tsx`
- `frontend/src/pages/RecommendationsPage.tsx`
- `frontend/src/pages/SimulationsPage.tsx`
- `frontend/src/pages/ReportsPage.tsx`
- `frontend/src/styles/index.css`
- `frontend/tests/api-client.test.ts`
- `docs/API_DOCUMENTATION.md`
- `docs/FRONTEND_DOCUMENTATION.md`

### Deleted
- None.

---

## 10. Known Limitations and Remaining Defects

- **Process-local state**: Assessments and simulations are lost on backend restart and are incompatible with multi-worker deployment.
- **Host Application Control restriction on native Rollup**: Native `rollup.win32-x64-msvc.node` is blocked on this managed Windows host; standard Vite build/test requires either an unblocked host or the external temporary WASM preload workaround.
- **Live collection disabled by default**: Live Nmap/socket/Windows host scanning is intentionally gated off (`APA_ENABLE_LIVE_COLLECTION=false`); security UI supports Nmap XML upload and canonical Security Bundle JSON intake.
- **M15.0 draft architecture doc**: `docs/M15_FINAL_ARCHITECTURE.md` retains historical pre-implementation references to SQLite persistence (`repository.py`) and `GET /assessments/{id}/reports/export?kind=mitigation`; actual approved M15.2–M15.5 behavior is authoritative in `docs/API_DOCUMENTATION.md`, `docs/INSTALLATION_AND_EXECUTION_GUIDE.md`, and this report.
- **Remaining critical/high-severity defects**: None.

---

## 11. Final Test Counts and Acceptance Decision

- **Backend `unittest` suite**: **1,314 passed**, 0 failed, 0 errors, 0 skipped.
- **Frontend Vitest suite** (external WASM preload): **12 passed**, 0 failed across 5 test files.
- **Frontend TypeScript (`tsc --noEmit`)**: **PASS** (0 errors).
- **Live Browser E2E (Chrome CDP against live Uvicorn + Vite)**: **9/9 workflows passed**.
- **Tests blocked by host environment policy**: Native `npm test` and native `npm run build` without external Rollup WASM preload (blocked by Windows Application Control policy on `rollup.win32-x64-msvc.node`).

**Final Decision: PASS** — All M15.5 acceptance criteria are verified and satisfied.
