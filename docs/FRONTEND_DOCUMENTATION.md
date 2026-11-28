# Frontend Documentation (M15.3–M15.5)

The frontend is a Vite + React + TypeScript single-page application under
`frontend/`. It is a presentation and interaction layer over the FastAPI
backend (`/api/v1`); it does not implement graph analysis, path enumeration,
vulnerability correlation, risk scoring, remediation, or client-side
persistence.

## Technology stack

- React `18.3.1` and TypeScript `5.7.3`
- Vite `6.0.7`
- Tailwind CSS `3.4.17` with application-specific CSS tokens (`frontend/src/styles/index.css`)
- React Router `6.28.1`
- `@xyflow/react` `12.3.5` for interactive backend topology visualization
- Lucide React `0.468.0` and Recharts `2.15.0`
- Vitest `2.1.8`, React Testing Library `16.1.0`, and `jsdom` `25.0.1`

## Installation and development

From the repository root, start the backend in one terminal (single worker):

```powershell
.\.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --host 127.0.0.1 --port 8000
```

In another terminal inside `frontend/`:

```powershell
cd frontend
npm ci
copy .env.example .env
npm run dev
```

The Vite development server prints its local URL (`http://localhost:5173` or
`http://127.0.0.1:5173`). The default API URL is
`http://127.0.0.1:8000/api/v1`; override it with `VITE_API_BASE_URL` in
`frontend/.env`. Only `VITE_` values are exposed to browser code, and the
frontend contains no secrets or server-only configuration.

## Routes and page structure

Defined in `frontend/src/App.tsx`:

- `/` (`DashboardPage`): Lists assessments returned by `GET /api/v1/assessments` and surfaces process-local API availability notices.
- `/assessments/new` (`NewAssessmentPage`): Explicit two-mode intake wizard:
  - `legacy_network`: M1–M7 JSON upload/editor (`schema_version` `1.0` or `1.1`).
  - `security_assessment`: Supports Nmap XML multipart upload (`uploaded` provenance, authorized network scope, targets, `host`/`service` granularity) and canonical M8–M12 Security Bundle JSON (`bundle_json`) with optional `entry_points` and `scenario_context`.
- `/assessments/:assessmentId` (`AssessmentFrame` + `AppShell`): Assessment layout shell with header metadata and sidebar navigation.
  - `/assessments/:assessmentId/topology` (`TopologyPage` + `TopologyView`): Interactive `@xyflow/react` canvas rendering backend nodes/edges, entry/target styling, optional path highlighting via `?path=`, and M3 critical node/edge panels when returned.
  - `/assessments/:assessmentId/paths` (`PathsPage`): Enumerated simple paths (legacy) or M12 `TraceableAttackPath` hop details, feasibility/verification status, and M3 critical component tables.
  - `/assessments/:assessmentId/findings` (`FindingsPage`): Security-mode M11/M8 findings with search, verification-status filter (`all`, `unverified`, `verified`, `rejected`), provenance, and evidence IDs.
  - `/assessments/:assessmentId/risk` (`RiskPage`): Security-mode M13 risk summary keeping `ACCEPTED` and `POTENTIAL_UNVERIFIED` maxima in strictly separate panels, asset summaries, coverage counts, and Recharts bar chart.
  - `/assessments/:assessmentId/simulations` (`SimulationsPage`): Hypothetical mitigation runner and inline before-and-after comparison supporting legacy node/edge disabling and security-mode M14 actions (`firewall_block`, `patch_finding`, `disable_service`, `isolate_asset`, `condition_override`) with suggested backend target ID chips.
  - `/assessments/:assessmentId/recommendations` (`RecommendationsPage`): Security-mode M14 ranked remediation recommendations (`rank`, action type, targets, simulated peak reduction, `UNVERIFIED` status, and simulation disclaimer).
  - `/assessments/:assessmentId/reports` (`ReportsPage`): Preview and browser file download for JSON and plain-text reports via `GET /api/v1/assessments/{id}/reports/export`.

The centralized API client in `frontend/src/services/api/client.ts` handles the
base URL, request timeouts (`408`), multipart `FormData` uploads, structured
`{error: {code, message, details}}` parsing, and backend-unavailable errors.

## Mode separation and safety

- Selected assessments are always fetched from the backend. `AppShell.tsx` hides security-only sidebar links (`Findings`, `Risk analysis`, `Recommendations`) when `assessment_mode` is `legacy_network`; direct navigation to those backend endpoints is also blocked by the API with HTTP `409 Conflict`.
- `AppShell.tsx` queries `GET /api/v1/health` and displays the server-controlled `live_collection_enabled` status in the sidebar footer. The frontend provides no live-scan toggle and cannot override `APA_ENABLE_LIVE_COLLECTION=false`.
- `SimulationsPage.tsx` displays the exact M14 simulation disclaimer before and after execution (`Simulated mitigation analysis only; no real system configuration was changed or verified.`) and labels results `UNVERIFIED`.

## Testing and build

```powershell
cd frontend
npm run typecheck
npm test
npm run build
```

## Current limitations

- **Process-local backend state:** Assessments and simulations are held in process memory by the FastAPI backend (`AssessmentService`). Restarting the backend loses all records, causing subsequent lookups to return HTTP `404`, which `AssessmentFrame.tsx` surfaces with an explicit error message.
- **Single-worker deployment only:** Multi-worker Uvicorn deployment (`--workers > 1`) is unsupported because in-memory assessment state is not shared across workers.
- **Live collection disabled by default:** `APA_ENABLE_LIVE_COLLECTION` defaults to `false` on the server and cannot be enabled from the frontend.
- **Windows Application Control on native Rollup:** On managed Windows hosts where Windows Application Control blocks native `.node` addons (`frontend/node_modules/@rollup/rollup-win32-x64-msvc/rollup.win32-x64-msvc.node`), `npm run typecheck` runs normally while `npm run dev`, `npm test`, and `npm run build` fail at Rollup startup unless run on an unblocked host or using an external temporary `@rollup/wasm-node` preload workaround (documented in [INSTALLATION_AND_EXECUTION_GUIDE.md](INSTALLATION_AND_EXECUTION_GUIDE.md); not part of the shipped application).
- **Operator-supplied M14 targets:** The backend does not expose a dedicated endpoint listing all candidate M14 target actions; `SimulationsPage.tsx` derives suggested target IDs from returned findings, paths, and recommendations while accepting explicit UUIDs or `name=true` condition overrides.
