import { FlaskConical, Info, LoaderCircle, ShieldAlert } from "lucide-react";
import { FormEvent, useMemo, useState } from "react";
import { apiClient, ApiClientError } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { useAssessmentId } from "../components/layout/AssessmentHeader";
import { formatValue, titleCase } from "../utils/display";

const DISCLAIMER = "Simulated mitigation analysis only; no real system configuration was changed or verified.";

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function actionForInput(actionType: string, label: string, identifiers: string[]) {
  const common = {
    action_type: actionType,
    label,
    target_asset_ids: [],
    target_service_ids: [],
    target_finding_ids: [],
    target_transition_ids: [],
    condition_overrides: {},
    rationale: "Frontend-requested hypothetical simulation",
  };
  if (actionType === "firewall_block") return { ...common, target_transition_ids: identifiers };
  if (actionType === "patch_finding") return { ...common, target_finding_ids: identifiers };
  if (actionType === "disable_service") return { ...common, target_service_ids: identifiers };
  if (actionType === "isolate_asset") return { ...common, target_asset_ids: identifiers };
  return {
    ...common,
    condition_overrides: Object.fromEntries(
      identifiers.map((item) => {
        const [key, rawValue] = item.split("=");
        return [key.trim(), rawValue !== "false"];
      })
    ),
  };
}

function parseDisabledEdges(raw: string): [string, string][] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .map((entry) => {
      const parts = entry.includes("->") ? entry.split("->") : entry.split(":");
      if (parts.length !== 2) return null;
      const src = parts[0].trim();
      const tgt = parts[1].trim();
      return src && tgt ? ([src, tgt] as [string, string]) : null;
    })
    .filter((item): item is [string, string] => item !== null);
}

export function SimulationsPage() {
  const id = useAssessmentId();
  const assessment = useApi(() => apiClient.assessment(id), [id]);
  const isSecurity = assessment.data?.assessment_mode === "security_assessment";
  const topology = useApi(() => isSecurity ? apiClient.topology(id) : Promise.resolve(null), [id, isSecurity]);
  const findings = useApi(() => isSecurity ? apiClient.findings(id) : Promise.resolve(null), [id, isSecurity]);
  const paths = useApi(() => isSecurity ? apiClient.paths(id) : Promise.resolve(null), [id, isSecurity]);
  const recommendations = useApi(() => isSecurity ? apiClient.recommendations(id) : Promise.resolve(null), [id, isSecurity]);

  const [label, setLabel] = useState("");
  const [actionType, setActionType] = useState("firewall_block");
  const [targetIds, setTargetIds] = useState("");
  const [disabledNodes, setDisabledNodes] = useState("");
  const [disabledEdges, setDisabledEdges] = useState("");
  const [result, setResult] = useState<Awaited<ReturnType<typeof apiClient.simulate>> | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const suggestedIds = useMemo(() => {
    const items: Array<{ label: string; id: string }> = [];
    const nodeLabels = new Map<string, string>();
    for (const node of topology.data?.nodes || []) {
      nodeLabels.set(node.id, String(node.label || node.id));
    }

    if (actionType === "patch_finding") {
      for (const f of findings.data?.findings || []) {
        if (typeof f.finding_id === "string") {
          items.push({ label: `${String(f.title || f.finding_id)} (${f.finding_id.slice(0, 8)}…)`, id: f.finding_id });
        }
      }
    } else if (actionType === "firewall_block") {
      const seen = new Set<string>();
      for (const p of paths.data?.paths || []) {
        if (Array.isArray(p.hops)) {
          for (const hop of p.hops as Record<string, unknown>[]) {
            const srcLabel = nodeLabels.get(String(hop.source_node_id || "")) || String(hop.source_node_id || "");
            const tgtLabel = nodeLabels.get(String(hop.target_node_id || "")) || String(hop.target_node_id || "");
            const hopRoute = srcLabel && tgtLabel ? `${srcLabel} → ${tgtLabel}` : "";
            const transitions: Record<string, unknown>[] = [];
            if (hop.representative_transition && typeof hop.representative_transition === "object") {
              transitions.push(hop.representative_transition as Record<string, unknown>);
            }
            if (Array.isArray(hop.alternative_transitions)) {
              for (const alt of hop.alternative_transitions) {
                if (alt && typeof alt === "object") transitions.push(alt as Record<string, unknown>);
              }
            }
            for (const tr of transitions) {
              if (typeof tr.transition_id === "string" && !seen.has(tr.transition_id)) {
                seen.add(tr.transition_id);
                const routeText = hopRoute ? ` [${hopRoute}]` : "";
                items.push({
                  label: `${String(tr.label || "Transition")}${routeText} (${tr.transition_id.slice(0, 8)}…)`,
                  id: tr.transition_id,
                });
              }
            }
          }
        }
      }
    } else if (actionType === "disable_service") {
      const seen = new Set<string>();
      for (const rec of recommendations.data?.recommendations || []) {
        const action = rec.action as Record<string, unknown> | undefined;
        if (action && Array.isArray(action.target_service_ids)) {
          for (const sid of action.target_service_ids) {
            if (typeof sid === "string" && !seen.has(sid)) {
              seen.add(sid);
              items.push({ label: `${String(action.label || "Service")} (${sid.slice(0, 8)}…)`, id: sid });
            }
          }
        }
      }
    } else if (actionType === "isolate_asset") {
      const seen = new Set<string>();
      for (const node of topology.data?.nodes || []) {
        if (!node.is_entry_point && !node.is_protected_target && !seen.has(node.id)) {
          seen.add(node.id);
          items.push({ label: `${String(node.label || "Asset")} (${node.id.slice(0, 8)}…)`, id: node.id });
        }
      }
      for (const f of findings.data?.findings || []) {
        if (Array.isArray(f.subject_asset_ids)) {
          for (const aid of f.subject_asset_ids) {
            if (typeof aid === "string" && !seen.has(aid)) {
              seen.add(aid);
              items.push({ label: `${nodeLabels.get(aid) || "Asset"} (${aid.slice(0, 8)}…)`, id: aid });
            }
          }
        }
      }
    }
    return items;
  }, [actionType, topology.data, findings.data, paths.data, recommendations.data]);

  if (assessment.loading) return <LoadingState />;
  if (assessment.error || !assessment.data) return <ErrorState message={assessment.error?.message || "Assessment unavailable"} />;

  const isLegacy = assessment.data.assessment_mode === "legacy_network";

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    const identifiers = targetIds.split(",").map((item) => item.trim()).filter(Boolean);
    const parsedEdges = parseDisabledEdges(disabledEdges);
    if (isLegacy && disabledEdges.trim() && parsedEdges.length === 0) {
      setError("Format disabled edges as 'Source->Target', comma separated.");
      return;
    }
    if (!isLegacy && !label.trim()) {
      setError("Name the hypothetical action.");
      return;
    }
    if (!isLegacy && !identifiers.length) {
      setError("Select or enter at least one backend UUID from the assessment results.");
      return;
    }
    if (!isLegacy && actionType !== "condition_override") {
      const invalid = identifiers.filter((ident) => !UUID_REGEX.test(ident));
      if (invalid.length > 0) {
        setError(`Invalid target identifier(s): ${invalid.join(", ")}. This action requires backend UUIDs (select from the suggested chips rather than entering IP addresses).`);
        return;
      }
    }
    setBusy(true);
    try {
      const response = await apiClient.simulate(id, {
        disabled_nodes: isLegacy ? disabledNodes.split(",").map((item) => item.trim()).filter(Boolean) : [],
        disabled_edges: isLegacy ? parsedEdges : [],
        actions: isLegacy ? [] : [actionForInput(actionType, label.trim(), identifiers)],
        max_paths: 100,
      });
      setResult(response);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Simulation failed.");
    } finally {
      setBusy(false);
    }
  }

  const delta = result?.delta_summary as Record<string, unknown> | undefined;
  const targetOutcomes = Array.isArray(result?.result?.target_outcomes)
    ? result.result.target_outcomes as Record<string, unknown>[]
    : [];

  return <section className="content-section">
    <div className="section-title">
      <div>
        <h2>Mitigation simulator</h2>
        <p className="muted">Run a backend simulation without changing real system configuration.</p>
      </div>
      <span className="metric-chip"><FlaskConical size={15} />Hypothetical only</span>
    </div>
    <div className="simulation-warning">
      <ShieldAlert size={20} />
      <div>
        <strong>{DISCLAIMER}</strong>
        <span>Results remain UNVERIFIED and must not be presented as completed remediation.</span>
      </div>
    </div>
    {isLegacy ? (
      <div className="notice"><Info size={16} /><span>Legacy mode supports graph mitigation simulations only. Domain M14 actions are unavailable for this assessment.</span></div>
    ) : (
      <div className="notice"><Info size={16} /><span>Security simulations use the M14 action contract. Select or enter target UUIDs returned by the assessment findings, services, assets, or paths endpoints. Note: firewall_block only affects transitions whose condition models firewall_blocked; conditionless modeled reachability edges are unaffected unless modeled with a condition or targeted via isolate_asset.</span></div>
    )}
    <form className="panel form-panel simulation-form" onSubmit={submit}>
      {isLegacy ? (
        <>
          <label>
            Nodes to hypothetically disable
            <input value={disabledNodes} onChange={(event) => setDisabledNodes(event.target.value)} placeholder="node IDs, comma separated" />
          </label>
          <label>
            Edges to hypothetically disable
            <input value={disabledEdges} onChange={(event) => setDisabledEdges(event.target.value)} placeholder="WAN-Gateway->DMZ-Web, comma separated" />
          </label>
        </>
      ) : (
        <>
          <label>
            Action label
            <input value={label} onChange={(event) => setLabel(event.target.value)} placeholder="e.g. Block exposed service" />
          </label>
          <label>
            Action type
            <select value={actionType} onChange={(event) => setActionType(event.target.value)}>
              <option value="firewall_block">Firewall block</option>
              <option value="patch_finding">Patch finding</option>
              <option value="disable_service">Disable service</option>
              <option value="isolate_asset">Isolate asset</option>
              <option value="condition_override">Condition override</option>
            </select>
          </label>
          <label>
            {actionType === "condition_override" ? "Condition overrides (name=true)" : "Target identifiers (comma separated)"}
            <input value={targetIds} onChange={(event) => setTargetIds(event.target.value)} placeholder={actionType === "condition_override" ? "firewall_blocked=true" : "UUIDs from backend results"} />
          </label>
        </>
      )}
      <button className="button button-primary" disabled={busy}>
        {busy ? <><LoaderCircle className="spin" size={16} />Running simulation…</> : "Run hypothetical simulation"}
      </button>
      {!isLegacy && suggestedIds.length > 0 && (
        <div className="span-full">
          <small className="muted">Available backend identifiers for {titleCase(actionType)}:</small>
          <div className="chip-row">
            {suggestedIds.map((item) => (
              <button
                type="button"
                className="chip-button"
                key={item.id}
                onClick={() => setTargetIds((prev) => (prev.trim() ? `${prev.trim()}, ${item.id}` : item.id))}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      )}
      {error && <div className="inline-error span-full" role="alert">{error}</div>}
    </form>

    {result && (
      <div className="panel simulation-result">
        <div className="card-top">
          <h3>Simulation result</h3>
          <StatusBadge value="UNVERIFIED" />
        </div>
        <p className="disclaimer">{result.disclaimer || DISCLAIMER}</p>
        {isLegacy ? (
          <div className="risk-cards" style={{ marginTop: 14 }}>
            <div className="metric-card"><small>Baseline reachable targets</small><strong>{formatValue((result.result.baseline_targets as unknown[] | undefined)?.join(", ") || "None")}</strong></div>
            <div className="metric-card"><small>Mitigated reachable targets</small><strong>{formatValue((result.result.mitigated_targets as unknown[] | undefined)?.join(", ") || "None")}</strong></div>
            <div className="metric-card"><small>Removed paths</small><strong>{String((result.result.removed_paths as unknown[] | undefined)?.length ?? 0)}</strong></div>
          </div>
        ) : (
          <>
            {delta && (
              <div className="risk-cards" style={{ marginTop: 14 }}>
                <div className="metric-card"><small>Paths eliminated / blocked</small><strong>{formatValue(delta.paths_eliminated_or_blocked)}</strong></div>
                <div className="metric-card"><small>Baseline vs mitigated tech peak</small><strong>{`${formatValue(delta.baseline_technical_peak)} → ${formatValue(delta.mitigated_technical_peak)}`}</strong></div>
                <div className="metric-card"><small>Tech peak reduction</small><strong>{formatValue(delta.technical_peak_reduction)}</strong></div>
              </div>
            )}
            {targetOutcomes.length > 0 && (
              <div className="table-wrap" style={{ marginTop: 14 }}>
                <table className="data-table">
                  <thead><tr><th>Target node</th><th>Baseline reachable</th><th>Mitigated status</th></tr></thead>
                  <tbody>
                    {targetOutcomes.map((item, idx) => (
                      <tr key={String(item.target_node_id || idx)}>
                        <td className="mono">{formatValue(item.target_node_id)}</td>
                        <td>{item.baseline_reachable ? "Yes" : "No"}</td>
                        <td><StatusBadge value={item.mitigated_status === "no_longer_reachable" ? "low" : "warning"} /> {titleCase(item.mitigated_status)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
        <pre>{JSON.stringify(result.result, null, 2)}</pre>
      </div>
    )}
    {!result && <EmptyState title="No simulation run" description="Submit a hypothetical action to view the comparison returned by M14." />}
  </section>;
}
