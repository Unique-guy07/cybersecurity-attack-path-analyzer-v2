import { Search, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { field, formatValue, titleCase } from "../utils/display";
import { useAssessmentId } from "../components/layout/AssessmentHeader";

function formatList(value: unknown): string {
  if (Array.isArray(value)) return value.length ? value.map(String).join(", ") : "—";
  return formatValue(value);
}

export function FindingsPage() {
  const id = useAssessmentId();
  const result = useApi(() => apiClient.findings(id), [id]);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const findings = useMemo(
    () =>
      (result.data?.findings || []).filter((finding) => {
        const haystack = JSON.stringify(finding).toLowerCase();
        const state = String(field(finding, "verification_status", "status", "risk_view") || "").toLowerCase();
        const matchesStatus =
          status === "all" ||
          state === status ||
          (status === "unverified" && (state.includes("unverified") || state.includes("potential"))) ||
          (status === "verified" && (state === "verified" || state.includes("accepted")));
        return haystack.includes(query.toLowerCase()) && matchesStatus;
      }),
    [result.data, query, status]
  );

  return <section className="content-section">
    <div className="section-title">
      <div>
        <h2>Vulnerabilities & findings</h2>
        <p className="muted">M11/M8 findings are shown only for full security assessments. Verification states are preserved as returned.</p>
      </div>
      <span className="metric-chip"><ShieldAlert size={15} />{findings.length} visible</span>
    </div>
    {result.loading ? <LoadingState /> : result.error ? <ErrorState message={result.error.message} retry={() => void result.reload()} /> : !result.data?.findings.length ? <EmptyState title="No findings returned" description="No vulnerability correlation records were supplied by the backend." /> : <>
      <div className="filters">
        <label className="search-box">
          <Search size={16} />
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search findings" />
        </label>
        <select aria-label="Filter by verification status" value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="all">All verification states</option>
          <option value="unverified">Unverified / Potential</option>
          <option value="verified">Verified</option>
          <option value="rejected">Rejected</option>
        </select>
      </div>
      <div className="data-list">
        {findings.map((finding, index) => {
          const verif = field(finding, "verification_status", "status", "risk_view");
          const severity = field(finding, "severity", "cvss", "cvss_score");
          const provenance = field(finding, "evidence_type", "provenance", "source");
          const confidence = field(finding, "confidence");
          const evidenceVal = field(finding, "evidence", "evidence_ids");
          const obsVal = field(finding, "supporting_observation_ids");
          return <article className="data-card" key={String(field(finding, "finding_id", "id") || index)}>
            <div className="card-top">
              <span className="eyebrow">{formatValue(field(finding, "finding_id", "id"))}</span>
              <div className="badge-row">
                {severity !== undefined && <StatusBadge value={severity} />}
                <StatusBadge value={verif ?? severity} />
              </div>
            </div>
            <h3>{formatValue(field(finding, "title", "cve_id", "cve", "name"))}</h3>
            <p>{formatValue(field(finding, "explanation", "description", "summary"))}</p>
            <div className="finding-grid">
              <span><small>Subject assets</small>{formatList(field(finding, "subject_asset_ids", "host_id", "host", "asset_id"))}</span>
              <span><small>Severity / Type</small>{`${titleCase(severity)}${finding.finding_type ? ` · ${titleCase(finding.finding_type)}` : ""}`}</span>
              <span><small>Provenance / Confidence</small>{`${titleCase(provenance)}${confidence ? ` · ${titleCase(confidence)}` : ""}`}</span>
              <span><small>Evidence / Observations</small>{`${formatList(evidenceVal)}${Array.isArray(obsVal) && obsVal.length ? ` (obs: ${obsVal.length})` : ""}`}</span>
            </div>
          </article>;
        })}
      </div>
    </>}
  </section>;
}
