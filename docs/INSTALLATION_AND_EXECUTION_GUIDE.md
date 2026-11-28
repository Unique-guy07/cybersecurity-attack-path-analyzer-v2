# Installation and Execution Guide (Windows)

This guide covers installing, running, testing, and troubleshooting the complete **Cybersecurity Attack-Path and Network Weakness Analyzer** application (FastAPI backend + React/Vite frontend + CLI) on Windows.

> [!NOTE]
> The API backend holds assessments and simulations in process-local memory only. Records are lost on backend restart and are not shared across multiple worker processes.

---

## 1. Prerequisites

| Component | Requirement / Verified Version | Notes |
|---|---|---|
| **Python** | `>=3.10` (`3.14.3` verified) | Configured in `pyproject.toml`; M1–M14 CLI core uses standard library only |
| **Node.js** | `24.15.0` verified | Required for the React/Vite frontend |
| **npm** | `11.12.1` verified | Included with Node.js |
| **Backend Dependencies** | `fastapi==0.115.6`, `pydantic==2.12.5`, `uvicorn==0.34.0`, `python-multipart==0.0.20` | Declared in `pyproject.toml`; optional `[test]` extra adds `httpx==0.28.1` for FastAPI `TestClient` tests |
| **Frontend Dependencies** | Locked in `frontend/package-lock.json` | React `18.3.1`, TypeScript `5.7.3`, Vite `6.0.7`, `@xyflow/react` `12.3.5`, Recharts `2.15.0`, Vitest `2.1.8` |

---

## 2. Backend Setup and Startup

Run all backend commands from the repository root (`cybersecurity-attack-path-analyzer-v2`).

### 2.1 Create Virtual Environment and Install Package

Install the package along with the optional `[test]` dependencies (`httpx==0.28.1` required by FastAPI `TestClient` tests):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]" --no-build-isolation
```

For runtime-only installation without test dependencies:

```powershell
python -m pip install -e . --no-build-isolation
```

If `.venv` already has the dependencies installed and you only want to refresh the editable link without network access:

```powershell
.\.venv\Scripts\python.exe -m pip install -e . --no-deps --no-build-isolation
```

### 2.2 Environment Variables

Default settings are safe by default (`src/attack_path_analyzer/api/config.py`):

| Variable | Default | Purpose |
|---|---|---|
| `APA_ENABLE_LIVE_COLLECTION` | `false` | Server-side gate for live M9/M10 collectors. Leave `false` unless explicitly authorized. Cannot be overridden by frontend requests. |
| `APA_MAX_UPLOAD_BYTES` | `10485760` (10 MiB) | Maximum Nmap XML upload size; larger uploads return HTTP `413`. |
| `APA_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated CORS origin allow-list. |

### 2.3 Start the Backend Server

Start Uvicorn with a single process worker (multi-worker mode is unsupported due to process-local in-memory state):

```powershell
.\.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --host 127.0.0.1 --port 8000
```

For development auto-reload:

```powershell
.\.venv\Scripts\python.exe -m uvicorn attack_path_analyzer.api.main:app --reload
```

### 2.4 Verify the Health Endpoint

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/health
```

Expected response:

```json
{
  "status": "ok",
  "service": "cybersecurity-attack-path-analyzer",
  "version": "0.15.2",
  "live_collection_enabled": false
}
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

---

## 3. Frontend Setup and Startup

Open a second terminal in `frontend/`.

### 3.1 Install Dependencies

```powershell
cd frontend
npm ci
```

### 3.2 Configure API Base URL

Create `frontend/.env` from the provided example:

```powershell
copy .env.example .env
```

`frontend/.env.example` defines:

```ini
VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1
```

### 3.3 Start the Frontend Dev Server

```powershell
npm run dev
```

Open the application in your browser at:

- `http://localhost:5173` (or `http://127.0.0.1:5173`, matching Vite's console output)

> [!IMPORTANT]
> On managed Windows hosts where Windows Application Control blocks native `.node` binaries (`frontend/node_modules/@rollup/rollup-win32-x64-msvc/rollup.win32-x64-msvc.node`), `npm run dev`, `npm test`, and `npm run build` will fail before application code loads. See Section 5 (Troubleshooting) for details and the temporary verification workaround.

---

## 4. Testing and Verification Commands

### 4.1 Complete Python Test Suite

From the repository root (requires the `[test]` extra installed in Section 2.1 for FastAPI `TestClient` tests):

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

Additional backend checks:

```powershell
.\.venv\Scripts\python.exe -m compileall -q src tests main.py
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe main.py -i examples/enterprise_network.json -f text
```

### 4.2 Frontend TypeScript Check, Unit Tests, and Build

From `frontend/`:

```powershell
npm run typecheck
npm test
npm run build
```

---

## 5. Troubleshooting

### Backend fails to start
- **Port `8000` already in use**: Start Uvicorn on another port (e.g., `--port 8001`) and update `VITE_API_BASE_URL` in `frontend/.env` accordingly.
- **`ModuleNotFoundError: No module named 'attack_path_analyzer'`**: Run `.\.venv\Scripts\python.exe -m pip install -e . --no-deps --no-build-isolation` from the repository root or verify you are using `.venv\Scripts\python.exe`.
- **Missing `fastapi` / `uvicorn` / `pydantic` / `python-multipart`**: Install runtime dependencies from `pyproject.toml` into `.venv`.

### Frontend fails to start
- **Missing `node_modules`**: Run `npm ci` inside `frontend/`.
- **Port `5173` already in use**: Vite increments to `5174`, which will be blocked by default backend CORS unless you pass `--strictPort` after freeing `5173` or add the origin to `APA_CORS_ORIGINS`.

### CORS problems
- Ensure the browser URL origin (`http://localhost:5173` or `http://127.0.0.1:5173`) is listed in `APA_CORS_ORIGINS`.
- Ensure `VITE_API_BASE_URL` matches the running backend host and port (`http://127.0.0.1:8000/api/v1`).

### API connection errors (`The backend is unavailable`)
- Confirm Uvicorn is running and `http://127.0.0.1:8000/api/v1/health` returns `{"status": "ok", ...}`.
- Check `frontend/.env` for typos in `VITE_API_BASE_URL`.

### Native Rollup dependency blocked by Windows Application Control
- **Symptom**: `npm run dev`, `npm test`, or `npm run build` exits immediately with `ERR_DLOPEN_FAILED` / `An Application Control policy has blocked this file` referencing `frontend/node_modules/@rollup/rollup-win32-x64-msvc/rollup.win32-x64-msvc.node`.
- **Cause**: Host Application Control policy blocks loading unsigned native `.node` addons inside `node_modules`.
- **Unmodified environments**: Ordinary hosts without this policy run `npm test`, `npm run dev`, and `npm run build` directly using `package-lock.json`.
- **Managed host verification workaround** (external to repository; do not commit to `package.json` or `package-lock.json`):
  1. Install `@rollup/wasm-node@4.68.9` into a temporary directory outside the repository (e.g., `%TEMP%\wasm-rollup`) with `npm install --prefix %TEMP%\wasm-rollup --no-save @rollup/wasm-node@4.68.9`.
  2. Create a temporary Node preload script outside the repository that redirects `@rollup/rollup-win32-x64-msvc` to `%TEMP%\wasm-rollup\node_modules\@rollup\wasm-node\dist\native.js`.
  3. Run `NODE_OPTIONS=--require <path-to-preload.cjs> npm test` (or `npm run dev` / `npm run build`), then clean up temporary files outside the repo and any `frontend/dist/` output as needed.

### Missing or expired assessment state (`404 Assessment was not found`)
- **Cause**: Assessments and simulations are held in process-local Python dictionaries (`AssessmentService`) with no database persistence. Restarting the backend or running multiple workers clears or isolates assessment state.
- **Resolution**: Re-create the assessment from the **New assessment** page after restarting the backend. Always run Uvicorn with a single worker (`--workers 1`, the default).
