# M15.2 API Documentation

The API is a thin HTTP adapter over the M15.1 application orchestrator and the
existing M14 simulation/reporting services. It does not create a database,
write assessment artifacts, or add a persistence layer. Assessment and
simulation records are process-local and are lost when the server exits.

## Run

```text
python -m uvicorn attack_path_analyzer.api.main:app --reload
```

Interactive OpenAPI documentation is available at `/docs`; the versioned API
base is `/api/v1`.

For local development, the API allows the Vite origins `http://localhost:5173`
and `http://127.0.0.1:5173`. Override the comma-separated allow-list with
`APA_CORS_ORIGINS`; credentials are not enabled. The frontend base URL is
configured separately with `VITE_API_BASE_URL`.

## Endpoints

- `GET /api/v1/health` → `200 OK` (returns service status, version, and server-side `live_collection_enabled` boolean)
- `GET /api/v1/assessments` → `200 OK` (lists process-local assessments)
- `POST /api/v1/assessments` → `201 Created` with JSON (`legacy_network` `network` payload or `security_assessment` `bundle_json`/fixture payload), or multipart fields `payload` (or `request`) and optional `file`/`nmap_xml` for an uploaded Nmap XML artifact
- `GET /api/v1/assessments/{assessment_id}` → `200 OK`
- `GET /api/v1/assessments/{assessment_id}/topology` → `200 OK`
- `GET /api/v1/assessments/{assessment_id}/paths` → `200 OK` (returns `TraceableAttackPath` records in security mode; returns enumerated paths plus M3 `critical_nodes` and `critical_edges` in legacy mode)
- `GET /api/v1/assessments/{assessment_id}/findings` → `200 OK` (`409 Conflict` in legacy mode)
- `GET /api/v1/assessments/{assessment_id}/risk-summary` → `200 OK` (`409 Conflict` in legacy mode)
- `GET /api/v1/assessments/{assessment_id}/recommendations` → `200 OK` (`409 Conflict` in legacy mode)
- `POST /api/v1/assessments/{assessment_id}/simulations` → `201 Created` (returns `disclaimer`, `result`, and M14 `delta_summary` in security mode)
- `GET /api/v1/assessments/{assessment_id}/simulations/{simulation_id}` → `200 OK` (retrieves a previously executed simulation for that assessment)
- `GET /api/v1/assessments/{assessment_id}/reports/export?format=json|text` → `200 OK` (returns `application/json` or `text/plain` attachment)

## Upload Rules and Error Responses

Nmap multipart uploads must use a filename ending in `.xml` and an XML or
generic binary content type (`application/xml`, `text/xml`,
`application/octet-stream`, or empty).

Legacy-network assessments remain limited to the legacy topology/path/report
and legacy graph-mitigation workflow. Security-only findings, risk summaries,
recommendations, and domain M14 actions return HTTP `409 Conflict` for legacy
records. Live collection is disabled by default and can only be enabled by
server configuration (`APA_ENABLE_LIVE_COLLECTION=true`).

Implemented HTTP error status codes:

- `400 Bad Request`: Missing multipart `payload`, empty upload (`empty_upload`), out-of-scope targets (`out_of_scope_target`), invalid simulation inputs/targets (`invalid_simulation`, `actions_required`, `simulation_failed`), or failed assessment processing (`assessment_failed`, `network_required`).
- `403 Forbidden`: Live collection requested when `APA_ENABLE_LIVE_COLLECTION` is disabled (`live_collection_disabled`).
- `404 Not Found`: Unknown `assessment_id`, `simulation_id`, or unavailable report (`assessment_not_found`, `simulation_not_found`, `report_not_found`).
- `409 Conflict`: Mode restriction (`mode_not_supported`) or M14 mitigation conflict (`mitigation_conflict`).
- `413 Content Too Large`: Upload exceeds `APA_MAX_UPLOAD_BYTES` (`upload_too_large`).
- `415 Unsupported Media Type`: Non-`.xml` filename or disallowed upload content type (`unsupported_upload_type`).
- `422 Unprocessable Entity`: Invalid JSON body/multipart payload (`invalid_json`), Pydantic schema failure (`validation_error`), or unsupported export format (`invalid_format`).
- `500 Internal Server Error`: Unhandled internal exception (`internal_error`, sanitized without stack traces).
- `503 Service Unavailable`: Required live collection capability (`nmap` binary or supported Windows host platform) is unavailable (`service_unavailable`).

Errors use a stable envelope:

```json
{"error": {"code": "assessment_not_found", "message": "Assessment was not found"}}
```
