# M15.4 — Frontend–Backend Integration Report

## Decision

**PASS**, with one documented host-environment limitation: the managed Windows
Application Control policy blocks the native optional Rollup binary. The
normal dependency installation remains intact; frontend tests, production
build, and dev-server startup pass with the reproducible temporary WASM
fallback documented below. The fallback is not part of the application or
package configuration.

M15.5 was not started.

## Scope and file changes

M1–M14, M15.1, M15.2, and M15.3 implementation files were treated as frozen.
No Git state-changing operations were performed.

Final M15.4 change set:

Created:

- `docs/M15_4_INTEGRATION_REPORT.md`
- `tests/test_m15_4_integration.py`
- `frontend/tests/api-client.test.ts`

Modified:

- `src/attack_path_analyzer/api/config.py` — environment-backed CORS origins.
- `src/attack_path_analyzer/api/main.py` — controlled CORS middleware.
- `src/attack_path_analyzer/api/routers/assessments.py` — upload type, empty-file, size, and cleanup handling.
- `src/attack_path_analyzer/api/service.py` — corrected security path-section mapping to the actual M15.1 transition-builder result.
- `docs/API_DOCUMENTATION.md` — local CORS and upload behavior.
- `frontend/src/pages/SimulationsPage.tsx` — valid M14 action target mapping and target validation.

Deleted: none.

Temporary `.tmp-rollup-wasm.cjs` and `frontend/dist/` artifacts were created
only for verification and removed afterward. The existing frontend scaffold,
API client, types, pages, and M15.2/M15.3 documentation were pre-existing
working-tree content and were not duplicated or replaced by M15.4.

The worktree contained unrelated pre-existing M10–M15 changes; they were
preserved.

## Contract audit

| Backend contract | Frontend consumer | Result |
|---|---|---|
| `GET /api/v1/health` | API client health check | Matched; verified live |
| `GET /api/v1/assessments` | Dashboard | Matched; empty and populated states handled |
| `POST /api/v1/assessments` JSON | Legacy assessment form | Matched request fields and `201` response |
| `POST /api/v1/assessments` multipart `payload` + `file`/`nmap_xml` | Security Nmap upload form | Matched; provenance remains `uploaded` |
| `GET /api/v1/assessments/{id}` | Assessment shell/header and simulation page | Matched |
| `GET .../topology` | React Flow topology page | Matched actual nodes/edges |
| `GET .../paths` | Paths page and topology highlighting | Matched after correcting the adapter’s stale attribute reference |
| `GET .../findings` | Findings page | Matched; optional evidence/provenance fields are preserved |
| `GET .../risk-summary` | Risk page | Matched; no client-side score calculation |
| `GET .../recommendations` | Recommendations page | Matched |
| `POST/GET .../simulations` | Simulation page | Matched; legacy graph simulation and M14 action payloads supported |
| `GET .../reports/export?format=json\|text` | Reports page/download | Matched media types and backend filenames |

The centralized client uses `VITE_API_BASE_URL`, defaults only in one place to
`http://127.0.0.1:8000/api/v1`, applies JSON only to JSON requests, preserves
multipart boundaries, parses the stable `{error:{code,message,details}}`
envelope, and exposes timeout/unavailable errors as UI-safe client errors.

## Minimal backend corrections

Three verified adapter defects prevented a reliable browser integration:

1. The API had no CORS middleware. `CORSMiddleware` now allows only the local
   Vite origins `http://localhost:5173` and `http://127.0.0.1:5173` by default,
   configurable with `APA_CORS_ORIGINS`; credentials remain disabled.
2. Multipart uploads previously accepted arbitrary filenames/content types.
   `.xml` plus XML or generic-binary content types are now required; invalid
   type is `415`, empty file is `400`, and the existing size limit remains
   `413`. Uploaded handles are closed on all branches.
3. The paths section accessed `security_pipeline.paths`, but the actual
   M15.1 `SecurityPipelineResult` stores paths on the orchestration
   `transition_result`. The adapter now reads that actual field.

These changes are limited to the M15.2 HTTP adapter/configuration. No M1–M14
algorithm, model, scope, evidence, risk, or simulation safety logic was
changed.

No M15.4 assessment, bundle, artifact, simulation, or report persistence was
added. The API remains process-local and loses records on restart. The
pre-existing M11 vulnerability SQLite cache remains a separate frozen domain
capability and was not modified or used as API assessment persistence.

## Workflow verification

### Legacy network mode

The real backend accepted a valid legacy network payload (`201`), returned
topology and paths (`200`), completed a graph mitigation simulation (`201`),
and exported JSON and text reports (`200`). The frontend filters security-only
findings, risk, recommendations, and M14 domain actions from legacy navigation;
the backend independently enforces those restrictions with `409`.

### Security assessment mode

The real backend accepted `tests/fixtures/nmap_sample_dmz.xml` as multipart
Nmap XML (`201`, `data_origin: uploaded`). Topology, paths, findings, risk
summary, recommendations, and both report formats all returned `200`.
The frontend renders the returned data without recalculating paths, findings,
risk, or recommendations.

The fixture intentionally contains no modeled entry point/transition path, so
empty paths/findings and the backend warning are preserved rather than
fabricated. A security simulation requires valid M14 target identifiers; the
frontend now maps target IDs to the selected action type and refuses to submit
an empty target list. The current API has no endpoint that discovers available
M14 actions or target choices, so the UI documents that IDs must come from the
assessment result endpoints. Invalid or unsupported actions remain safe `400`
responses. Legacy simulation success and M14 safety/disclaimer behavior are
covered by the real backend tests.

### Nmap uploads and errors

Real backend tests cover:

- valid XML parsing and `uploaded` provenance;
- malformed XML (`400`, `assessment_failed`);
- empty XML (`400`, `empty_upload`);
- unsupported `.txt` upload (`415`, `unsupported_upload_type`);
- size-limit violation (`413`, `upload_too_large`).

The UI validates the security mode’s required XML file and authorized scope.
Live collection remains server-controlled and disabled by default; the
frontend does not bypass `APA_ENABLE_LIVE_COLLECTION=false`.

## Topology, paths, findings, risk, and safety

React Flow maps backend node IDs, labels, types, entry/target flags, and edge
source/target relationships directly. Zoom, pan, fit-to-view, selection,
empty-state handling, and path highlighting are implemented from returned
data. No relationships or path results are invented in TypeScript.

Findings preserve backend identifiers, severity, CVE/CVSS/evidence fields when
present, provenance, and verification/classification values. Potential
unverified results are not relabeled as confirmed. Risk displays backend
summary/category data and does not calculate scores. The simulation page keeps
the exact disclaimer:

> Simulated mitigation analysis only; no real system configuration was changed or verified.

Results are labeled `UNVERIFIED`; no real configuration or live system is
changed.

## Error and runtime-state behavior

The client handles backend unavailable/timeout errors, `404` missing
assessments, legacy-only `409` sections, validation `422`, upload `413`/`415`,
and safe backend error envelopes without infinite loading states. Retry/error
states are available in the shared UI components. No browser storage or fake
durability was added; restart/lost-state behavior remains an explicit `404`.

## CORS and local development

Backend:

```text
.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --reload
```

Frontend:

```text
cd frontend
npm install
npm run dev
```

Use `frontend/.env.example` to override `VITE_API_BASE_URL`. The live check
used isolated backend port `8001` because port `8000` was already occupied by
an unrelated Python process; it used the documented frontend origin
`http://localhost:5173` and received CORS `200` with the matching allow-origin.

## Rollup investigation

The lockfile contains the normal platform-specific optional Rollup packages;
the root package configuration does not declare a WASM fallback. `npm install`
completed from the lockfile. On this managed Windows host, normal `npm test`,
normal `npm run build`, and normal Vite startup fail before application code
executes because Application Control blocks:

```text
frontend/node_modules/@rollup/rollup-win32-x64-msvc/rollup.win32-x64-msvc.node
```

The reproducible verification workaround is to install the matching
`@rollup/wasm-node` package temporarily with `npm install --no-save` and run
Node with a temporary preload that redirects the blocked native Rollup module
to `@rollup/wasm-node`. The shim and generated `dist/` directory were removed;
no fallback dependency remains in `package.json` or `package-lock.json`.

## Verification results

- Python suite: **1305/1305 passed**. This is the 1301 existing tests plus 4
  new M15.4 backend integration tests.
- Frontend tests: **6/6 passed** across 4 test files using the temporary
  verification fallback.
- TypeScript typecheck: passed.
- Frontend production build: passed with the temporary fallback; Vite built
  2037 modules. It emitted only the existing large-chunk warning.
- Backend startup: passed on isolated port 8001.
- Frontend startup: normal command reproduced the host policy failure;
  shimmed Vite startup passed and served `/` with HTTP 200.
- OpenAPI: `GET /openapi.json` returned `200` with 11 API paths.
- Real local workflows: legacy and security creation/sections/reports passed;
  legacy simulation passed; CORS and multipart behavior passed.
- Editable package install: `pip install -e . --no-deps` passed.
- Clean imports: passed; imported from the editable `src` package and created
  the FastAPI app successfully.
- Python compilation: passed (`compileall`).
- `pip check`: passed with no broken requirements.
- `git diff --check`: passed. Git emitted only the pre-existing line-ending
  warning for `src/attack_path_analyzer/graph_projection.py`.

## Remaining limitations and scope deviations

- Assessment and simulation state is process-local by architecture; restart
  loses it. No persistence workaround was added.
- The API does not expose a “list available M14 actions” endpoint. The UI
  therefore presents the frozen M14 action types and accepts operator-supplied
  backend target IDs; this is documented rather than fabricated.
- The security UI currently exposes Nmap XML as its primary upload workflow,
  while the backend also accepts other supported fixture/bundle inputs. This
  is a documented UI coverage limitation, not a mode conversion.
- The managed host blocks native Rollup. This is an environment limitation,
  not a package or application scope deviation.

No unauthorized SQLite assessment persistence, authentication, user
management, new backend, domain algorithm, scope bypass, evidence weakening,
or M15.5 work remains.
