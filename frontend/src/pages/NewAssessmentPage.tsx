import { FileUp, Info, LoaderCircle, Shield, UploadCloud } from "lucide-react";
import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { apiClient, ApiClientError } from "../services/api/client";
import type { AssessmentMode, CreateAssessmentRequest } from "../types/api";

const defaultNetwork = `{
  "schema_version": "1.0",
  "nodes": [],
  "edges": []
}`;

type SecurityInputKind = "nmap_xml" | "bundle_json";

export function NewAssessmentPage() {
  const navigate = useNavigate();
  const [mode, setMode] = useState<AssessmentMode>("security_assessment");
  const [securitySource, setSecuritySource] = useState<SecurityInputKind>("nmap_xml");
  const [granularity, setGranularity] = useState<"host" | "service">("host");
  const [name, setName] = useState("");
  const [network, setNetwork] = useState(defaultNetwork);
  const [bundleText, setBundleText] = useState("");
  const [entryPointsText, setEntryPointsText] = useState("");
  const [scenarioContextText, setScenarioContextText] = useState("");
  const [scope, setScope] = useState("");
  const [targets, setTargets] = useState("");
  const [file, setFile] = useState<File>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [success, setSuccess] = useState("");

  function switchMode(nextMode: AssessmentMode) {
    setMode(nextMode);
    setError("");
    setSuccess("");
  }

  async function loadJsonFile(selected: File | undefined, setter: (value: string) => void) {
    if (!selected) return;
    const text = await selected.text();
    setter(text);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setSuccess("");
    if (!name.trim()) {
      setError("Give the assessment a descriptive name.");
      return;
    }

    let parsedNetwork: Record<string, unknown> | undefined;
    if (mode === "legacy_network") {
      try {
        parsedNetwork = JSON.parse(network) as Record<string, unknown>;
      } catch {
        setError("Legacy network input must be valid JSON.");
        return;
      }
    }

    const included = scope.split(",").map((item) => item.trim()).filter(Boolean);
    let payload: CreateAssessmentRequest;

    if (mode === "legacy_network") {
      payload = {
        assessment_mode: mode,
        name: name.trim(),
        operator: "frontend",
        authorization_scope: included,
        granularity,
        network: parsedNetwork,
        config: { max_paths: 100 },
      };
    } else if (securitySource === "nmap_xml") {
      if (file && !file.name.toLowerCase().endsWith(".xml")) {
        setError("Upload an Nmap XML file with the .xml extension.");
        return;
      }
      if (!file) {
        setError("Select an Nmap XML upload for a security assessment.");
        return;
      }
      if (!scope.trim()) {
        setError("Provide at least one authorized network scope.");
        return;
      }
      payload = {
        assessment_mode: mode,
        name: name.trim(),
        operator: "frontend",
        authorization_scope: included,
        granularity,
        scope: { included, excluded: [] },
        targets: targets.split(",").map((item) => item.trim()).filter(Boolean),
        config: { max_paths: 100 },
      };
    } else {
      if (!bundleText.trim()) {
        setError("Provide a Security Assessment Bundle JSON payload.");
        return;
      }
      let parsedInput: Record<string, unknown>;
      try {
        parsedInput = JSON.parse(bundleText) as Record<string, unknown>;
      } catch {
        setError("Security bundle input must be valid JSON.");
        return;
      }
      let parsedEntryPoints: Record<string, unknown>[] | undefined;
      if (entryPointsText.trim()) {
        try {
          const rawEp = JSON.parse(entryPointsText);
          if (!Array.isArray(rawEp)) {
            setError("Entry points JSON must be an array.");
            return;
          }
          parsedEntryPoints = rawEp as Record<string, unknown>[];
        } catch {
          setError("Entry points input must be valid JSON.");
          return;
        }
      }
      let parsedScenarioContext: Record<string, unknown> | undefined;
      if (scenarioContextText.trim()) {
        try {
          const rawCtx = JSON.parse(scenarioContextText);
          if (!rawCtx || typeof rawCtx !== "object" || Array.isArray(rawCtx)) {
            setError("Scenario context JSON must be an object.");
            return;
          }
          parsedScenarioContext = rawCtx as Record<string, unknown>;
        } catch {
          setError("Scenario context input must be valid JSON.");
          return;
        }
      }
      const wrappedBundle = (parsedInput.bundle_json ?? parsedInput.bundle ?? parsedInput) as Record<string, unknown>;
      const embeddedScope = Array.isArray((wrappedBundle.assessment as Record<string, unknown> | undefined)?.authorization_scope)
        ? ((wrappedBundle.assessment as Record<string, unknown>).authorization_scope as unknown[]).map(String)
        : [];
      const effectiveScope = included.length ? included : embeddedScope;
      payload = {
        assessment_mode: mode,
        name: name.trim(),
        operator: "frontend",
        authorization_scope: effectiveScope,
        granularity: (parsedInput.granularity as "host" | "service" | undefined) ?? granularity,
        bundle_json: wrappedBundle,
        entry_points: parsedEntryPoints ?? (Array.isArray(parsedInput.entry_points) ? parsedInput.entry_points as Record<string, unknown>[] : []),
        scenario_context: parsedScenarioContext ?? (
          parsedInput.scenario_context && typeof parsedInput.scenario_context === "object" && !Array.isArray(parsedInput.scenario_context)
            ? parsedInput.scenario_context as Record<string, unknown>
            : {}
        ),
        config: { max_paths: 100 },
      };
    }

    setBusy(true);
    try {
      const created = await apiClient.createAssessment(
        payload,
        mode === "security_assessment" && securitySource === "nmap_xml" ? file : undefined
      );
      setSuccess("Assessment created. Opening its analysis workspace…");
      navigate(`/assessments/${created.assessment_id}/topology`);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "The assessment could not be created.");
    } finally {
      setBusy(false);
    }
  }

  return <div className="page narrow-page">
    <div className="page-heading">
      <div>
        <p className="eyebrow">ASSESSMENT INTAKE</p>
        <h1>New assessment</h1>
        <p className="muted">Choose the workflow explicitly. Inputs are sent to the existing FastAPI contract without frontend analysis.</p>
      </div>
    </div>
    <div className="mode-switch" role="radiogroup" aria-label="Assessment mode">
      <button type="button" className={mode === "legacy_network" ? "mode-card selected" : "mode-card"} onClick={() => switchMode("legacy_network")}>
        <NetworkIcon />
        <span><strong>Legacy Network Mode</strong><small>M1–M7 graph analysis and legacy reporting.</small></span>
      </button>
      <button type="button" className={mode === "security_assessment" ? "mode-card selected" : "mode-card"} onClick={() => switchMode("security_assessment")}>
        <Shield size={22} />
        <span><strong>Full Security Assessment</strong><small>M8–M14 findings, risk, simulation, and recommendations.</small></span>
      </button>
    </div>
    <form className="panel form-panel" onSubmit={submit}>
      <div className="form-grid">
        <label>
          Assessment name
          <input value={name} onChange={(event) => setName(event.target.value)} placeholder="e.g. Corporate branch review" />
        </label>
        {mode === "security_assessment" && (
          <label>
            Security input source
            <select value={securitySource} onChange={(event) => { setSecuritySource(event.target.value as SecurityInputKind); setError(""); }}>
              <option value="nmap_xml">Nmap XML upload (uploaded evidence)</option>
              <option value="bundle_json">Canonical Security Bundle JSON (M8–M12)</option>
            </select>
          </label>
        )}
        {mode === "legacy_network" ? (
          <>
            <label key="legacy-file">
              Load legacy JSON file (optional)
              <input key="legacy-file-input" type="file" accept=".json,application/json" onChange={(event) => void loadJsonFile(event.target.files?.[0], setNetwork)} />
            </label>
            <label key="legacy-json" className="span-2">
              Legacy network JSON
              <textarea key="legacy-json-textarea" value={network} onChange={(event) => setNetwork(event.target.value)} rows={13} spellCheck={false} />
            </label>
          </>
        ) : securitySource === "nmap_xml" ? (
          <>
            <label key="nmap-scope">
              Authorized networks
              <input key="nmap-scope-input" value={scope} onChange={(event) => setScope(event.target.value)} placeholder="192.0.2.0/24, comma separated" />
              <small>Scope is passed to the backend for enforcement.</small>
            </label>
            <label key="nmap-targets">
              Discovery targets
              <input key="nmap-targets-input" value={targets} onChange={(event) => setTargets(event.target.value)} placeholder="192.0.2.10, comma separated" />
            </label>
            <label key="nmap-granularity">
              Graph granularity
              <select key="nmap-granularity-select" value={granularity} onChange={(event) => setGranularity(event.target.value as "host" | "service")}>
                <option value="host">Host projection</option>
                <option value="service">Service projection</option>
              </select>
            </label>
            <label key="nmap-upload" className="span-2 upload-zone">
              <FileUp size={22} />
              <span><strong>Nmap XML upload</strong><small>Uploaded evidence only; this does not perform a live scan.</small></span>
              <input key="nmap-file-input" type="file" accept=".xml,text/xml,application/xml" onChange={(event) => setFile(event.target.files?.[0])} />
              {file && <em><UploadCloud size={15} />{file.name}</em>}
            </label>
          </>
        ) : (
          <>
            <label key="bundle-granularity">
              Graph granularity
              <select key="bundle-granularity-select" value={granularity} onChange={(event) => setGranularity(event.target.value as "host" | "service")}>
                <option value="host">Host projection</option>
                <option value="service">Service projection</option>
              </select>
            </label>
            <label key="bundle-file">
              Load bundle JSON file (optional)
              <input key="bundle-file-input" type="file" accept=".json,application/json" onChange={(event) => void loadJsonFile(event.target.files?.[0], setBundleText)} />
            </label>
            <label key="bundle-json" className="span-2">
              Security Bundle JSON
              <textarea key="bundle-json-textarea" value={bundleText} onChange={(event) => setBundleText(event.target.value)} rows={10} spellCheck={false} placeholder='{"serialization_schema_version": "1.0", "assessment": {...}, ...}' />
            </label>
            <label key="bundle-ep">
              Entry points JSON (optional array)
              <textarea key="bundle-ep-textarea" value={entryPointsText} onChange={(event) => setEntryPointsText(event.target.value)} rows={4} spellCheck={false} placeholder='[{"entry_point_id": "...", "assessment_id": "...", "asset_id": "...", "label": "Entry"}]' />
            </label>
            <label key="bundle-ctx">
              Scenario context JSON (optional object)
              <textarea key="bundle-ctx-textarea" value={scenarioContextText} onChange={(event) => setScenarioContextText(event.target.value)} rows={4} spellCheck={false} placeholder='{"network_reachable": true, "firewall_blocked": false, "exploit_mitigated": false}' />
            </label>
          </>
        )}
      </div>
      <div className="form-footer">
        <div className="form-note"><Info size={16} />Live collection is server-controlled and is not enabled by this interface.</div>
        <button className="button button-primary" disabled={busy}>{busy ? <><LoaderCircle className="spin" size={16} />Submitting…</> : "Create assessment"}</button>
      </div>
      {error && <div className="inline-error" role="alert">{error}</div>}
      {success && <div className="inline-success">{success}</div>}
    </form>
  </div>;
}

function NetworkIcon() { return <span className="network-icon">⌁</span>; }
