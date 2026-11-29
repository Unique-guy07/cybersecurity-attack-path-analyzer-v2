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

interface DiscoveredXmlHost {
  ip: string;
  hostname?: string;
}

function parseHostsFromNmapXml(xmlText: string): DiscoveredXmlHost[] {
  try {
    const doc = new DOMParser().parseFromString(xmlText, "application/xml");
    if (doc.querySelector("parsererror")) return [];
    const hosts: DiscoveredXmlHost[] = [];
    for (const hostEl of Array.from(doc.querySelectorAll("nmaprun > host"))) {
      const addrEl = hostEl.querySelector('address[addrtype="ipv4"]') ?? hostEl.querySelector("address");
      const ip = addrEl?.getAttribute("addr")?.trim();
      if (!ip) continue;
      const hostname = hostEl.querySelector("hostnames > hostname")?.getAttribute("name")?.trim() || undefined;
      hosts.push({ ip, hostname });
    }
    return hosts;
  } catch {
    return [];
  }
}

function parseModeledReachability(raw: string): Array<{ source_host: string; target_host: string }> {
  return raw
    .split(/\r?\n|,/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const parts = line.includes("->") ? line.split("->") : line.split(">");
      if (parts.length !== 2) return null;
      const source_host = parts[0].trim();
      const target_host = parts[1].trim();
      return source_host && target_host ? { source_host, target_host } : null;
    })
    .filter((item): item is { source_host: string; target_host: string } => item !== null);
}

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
  const [entryPointHosts, setEntryPointHosts] = useState("");
  const [protectedTargetHosts, setProtectedTargetHosts] = useState("");
  const [modeledReachabilityText, setModeledReachabilityText] = useState("");
  const [discoveredHosts, setDiscoveredHosts] = useState<DiscoveredXmlHost[]>([]);
  const [file, setFile] = useState<File>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [success, setSuccess] = useState("");

  async function handleNmapFileChange(selected: File | undefined) {
    setFile(selected);
    if (!selected) {
      setDiscoveredHosts([]);
      return;
    }
    if (typeof selected.text === "function") {
      const text = await selected.text();
      setDiscoveredHosts(parseHostsFromNmapXml(text));
    }
  }

  function appendHostToken(current: string, setter: (next: string) => void, ip: string) {
    const tokens = current.split(",").map((item) => item.trim()).filter(Boolean);
    if (tokens.includes(ip)) {
      setter(tokens.filter((item) => item !== ip).join(", "));
    } else {
      setter([...tokens, ip].join(", "));
    }
  }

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
      const parsedReachability = parseModeledReachability(modeledReachabilityText);
      if (modeledReachabilityText.trim() && parsedReachability.length === 0) {
        setError("Format modelled reachability as 'source_host -> target_host' (one per line or comma separated).");
        return;
      }
      let parsedNmapScenarioContext: Record<string, unknown> | undefined;
      if (scenarioContextText.trim()) {
        try {
          const rawCtx = JSON.parse(scenarioContextText);
          if (!rawCtx || typeof rawCtx !== "object" || Array.isArray(rawCtx)) {
            setError("Scenario context JSON must be an object.");
            return;
          }
          parsedNmapScenarioContext = rawCtx as Record<string, unknown>;
        } catch {
          setError("Scenario context input must be valid JSON.");
          return;
        }
      }
      payload = {
        assessment_mode: mode,
        name: name.trim(),
        operator: "frontend",
        authorization_scope: included,
        granularity,
        scope: { included, excluded: [] },
        targets: targets.split(",").map((item) => item.trim()).filter(Boolean),
        entry_point_hosts: entryPointHosts.split(",").map((item) => item.trim()).filter(Boolean),
        protected_target_hosts: protectedTargetHosts.split(",").map((item) => item.trim()).filter(Boolean),
        modeled_reachability: parsedReachability,
        scenario_context: parsedNmapScenarioContext ?? {},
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
              <input key="nmap-file-input" type="file" accept=".xml,text/xml,application/xml" onChange={(event) => void handleNmapFileChange(event.target.files?.[0])} />
              {file && <em><UploadCloud size={15} />{file.name}</em>}
            </label>
            <label key="nmap-entry-points">
              Entry point hosts (IPs or hostnames)
              <input key="nmap-ep-input" value={entryPointHosts} onChange={(event) => setEntryPointHosts(event.target.value)} placeholder="e.g. 172.16.50.10" />
              {discoveredHosts.length > 0 && (
                <div className="chip-row">
                  {discoveredHosts.map((h) => (
                    <button type="button" className="chip-button" key={`ep-${h.ip}`} onClick={() => appendHostToken(entryPointHosts, setEntryPointHosts, h.ip)}>
                      {h.hostname ? `${h.ip} (${h.hostname})` : h.ip}
                    </button>
                  ))}
                </div>
              )}
            </label>
            <label key="nmap-protected-targets">
              Protected target hosts (IPs or hostnames)
              <input key="nmap-pt-input" value={protectedTargetHosts} onChange={(event) => setProtectedTargetHosts(event.target.value)} placeholder="e.g. 172.16.50.13" />
              {discoveredHosts.length > 0 && (
                <div className="chip-row">
                  {discoveredHosts.map((h) => (
                    <button type="button" className="chip-button" key={`pt-${h.ip}`} onClick={() => appendHostToken(protectedTargetHosts, setProtectedTargetHosts, h.ip)}>
                      {h.hostname ? `${h.ip} (${h.hostname})` : h.ip}
                    </button>
                  ))}
                </div>
              )}
            </label>
            <label key="nmap-modeled-reachability" className="span-2">
              Modelled cross-subnet reachability (optional)
              <textarea key="nmap-reach-textarea" value={modeledReachabilityText} onChange={(event) => setModeledReachabilityText(event.target.value)} rows={3} spellCheck={false} placeholder={"10.50.1.10 -> 10.50.2.10\n10.50.2.10 -> 10.50.3.10"} />
              <small>Explicitly models cross-subnet connections as MODELED / UNVERIFIED without relaxing Class 4 rules.</small>
            </label>
            <label key="nmap-scenario-ctx" className="span-2">
              Scenario context JSON (optional)
              <textarea key="nmap-ctx-textarea" value={scenarioContextText} onChange={(event) => setScenarioContextText(event.target.value)} rows={2} spellCheck={false} placeholder='{"network_reachable": true, "firewall_blocked": false, "exploit_mitigated": false}' />
              <small>Leave blank for open-world baseline (POTENTIAL_INCOMPLETE when defensive telemetry is unobserved), or supply explicit scenario assumptions for Stage C POTENTIAL_UNVERIFIED evaluation.</small>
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
