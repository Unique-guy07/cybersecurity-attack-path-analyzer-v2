import { AlertTriangle, BarChart3, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { EmptyState, ErrorState, LoadingState } from "../components/common/States";
import { StatusBadge } from "../components/common/StatusBadge";
import { field, formatValue, titleCase } from "../utils/display";
import { useAssessmentId } from "../components/layout/AssessmentHeader";

interface MaxBucket {
  view?: string;
  dimension?: string;
  minimum?: number | null;
  maximum?: number | null;
  score_status?: string;
}

function formatBounds(bucket: MaxBucket | undefined): string {
  if (!bucket || bucket.minimum === null || bucket.minimum === undefined || bucket.maximum === null || bucket.maximum === undefined) {
    return bucket?.score_status ? titleCase(bucket.score_status) : "Unavailable";
  }
  return bucket.minimum === bucket.maximum
    ? `${bucket.maximum.toFixed(1)} (${titleCase(bucket.score_status)})`
    : `${bucket.minimum.toFixed(1)}–${bucket.maximum.toFixed(1)} (${titleCase(bucket.score_status)})`;
}

function pickTech(buckets: unknown): MaxBucket | undefined {
  if (!Array.isArray(buckets)) return undefined;
  return (buckets as MaxBucket[]).find((item) => item.dimension === "technical");
}

function pickBus(buckets: unknown): MaxBucket | undefined {
  if (!Array.isArray(buckets)) return undefined;
  return (buckets as MaxBucket[]).find((item) => item.dimension === "business");
}

export function RiskPage() {
  const id = useAssessmentId();
  const result = useApi(() => apiClient.riskSummary(id), [id]);
  const summary = result.data?.summary as Record<string, unknown> | null | undefined;

  const maximaList = Array.isArray(summary?.maxima) ? summary.maxima as MaxBucket[] : [];
  const acceptedTech = pickTech(summary?.accepted_maxima);
  const acceptedBus = pickBus(summary?.accepted_maxima);
  const potentialTech = pickTech(summary?.potential_unverified_maxima);
  const potentialBus = pickBus(summary?.potential_unverified_maxima);
  const incompleteTech = maximaList.find((item) => item.view === "potential_incomplete" && item.dimension === "technical");
  const incompleteBus = maximaList.find((item) => item.view === "potential_incomplete" && item.dimension === "business");

  const assetSummaries = Array.isArray(summary?.asset_summaries) ? summary.asset_summaries as Record<string, unknown>[] : [];
  const coverageCounts = (summary?.coverage_counts && typeof summary.coverage_counts === "object")
    ? summary.coverage_counts as Record<string, unknown>
    : {};
  const rejectedCounts = (summary?.rejected_counts && typeof summary.rejected_counts === "object")
    ? summary.rejected_counts as Record<string, unknown>
    : {};
  const chartData = Array.isArray(summary?.categories)
    ? summary.categories.map((item) => {
        const record = item as Record<string, unknown>;
        return { name: String(field(record, "category", "label", "name") || "risk"), score: Number(field(record, "score", "value") || 0) };
      })
    : maximaList
        .filter((item) => item.dimension === "technical" && typeof item.maximum === "number")
        .map((item) => ({ name: titleCase(item.view), score: Number(item.maximum) }));

  return <section className="content-section">
    <div className="section-title">
      <div>
        <h2>Risk analysis</h2>
        <p className="muted">M13 risk outputs remain unchanged; ACCEPTED and POTENTIAL_UNVERIFIED views are strictly separated.</p>
      </div>
      <span className="metric-chip"><BarChart3 size={15} />{formatValue(field(summary ?? undefined, "calculation_version")) || "M13"}</span>
    </div>
    {result.data?.warnings?.length ? (
      <div className="notice"><AlertTriangle size={16} /><span>{result.data.warnings.join(" ")}</span></div>
    ) : null}
    {result.loading ? <LoadingState /> : result.error ? <ErrorState message={result.error.message} retry={() => void result.reload()} /> : !summary ? <EmptyState title="No risk summary returned" description="Risk scoring is available only when the selected security assessment has completed its backend workflow." /> : (
      <div className="risk-layout">
        <div className="risk-split">
          <div className="panel view-panel">
            <div className="card-top">
              <h3>Confirmed Risk (ACCEPTED)</h3>
              <StatusBadge value="accepted" />
            </div>
            <p className="muted">Verified findings/transitions eligible under M13 accepted rules.</p>
            <div className="risk-cards two-col">
              <Metric icon={<ShieldCheck />} label="Technical max" value={formatBounds(acceptedTech)} />
              <Metric icon={<BarChart3 />} label="Business max" value={formatBounds(acceptedBus)} />
            </div>
          </div>
          <div className="panel view-panel">
            <div className="card-top">
              <h3>Potential Risk (POTENTIAL_UNVERIFIED)</h3>
              <StatusBadge value="potential_unverified" />
            </div>
            <p className="muted">Unverified observations/findings — never promoted to confirmed risk.</p>
            <div className="risk-cards two-col">
              <Metric icon={<TriangleAlert />} label="Technical max" value={formatBounds(potentialTech)} />
              <Metric icon={<ShieldAlert />} label="Business max" value={formatBounds(potentialBus)} />
            </div>
          </div>
          <div className="panel view-panel">
            <div className="card-top">
              <h3>Incomplete / Open-World Risk (POTENTIAL_INCOMPLETE)</h3>
              <StatusBadge value="potential_incomplete" />
            </div>
            <p className="muted">Open-world baseline bounds where defensive telemetry (firewall or exploit mitigation) is unobserved.</p>
            <div className="risk-cards two-col">
              <Metric icon={<TriangleAlert />} label="Technical bounds" value={formatBounds(incompleteTech)} />
              <Metric icon={<ShieldAlert />} label="Business bounds" value={formatBounds(incompleteBus)} />
            </div>
          </div>
        </div>

        <div className="risk-cards">
          <Metric icon={<BarChart3 />} label="Assets summarized" value={String(assetSummaries.length)} />
          <Metric icon={<TriangleAlert />} label="Rejected scores" value={formatValue(rejectedCounts.rejected_scores ?? 0)} />
          <Metric icon={<ShieldCheck />} label="Coverage breakdown" value={Object.keys(coverageCounts).length ? Object.entries(coverageCounts).map(([k, v]) => `${titleCase(k)}: ${v}`).join(" · ") : "—"} />
        </div>

        {chartData.length > 0 && (
          <div className="panel chart-panel">
            <h3>Backend-supplied technical maxima by lifecycle view</h3>
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={chartData}>
                <CartesianGrid stroke="#20344b" vertical={false} />
                <XAxis dataKey="name" stroke="#7f9bb7" />
                <YAxis stroke="#7f9bb7" domain={[0, 100]} />
                <Tooltip contentStyle={{ background: "#0d1b2a", border: "1px solid #20344b" }} />
                <Bar dataKey="score" fill="#45d4e8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        {assetSummaries.length > 0 && (
          <div className="panel">
            <h3>Asset risk & coverage summary</h3>
            <p className="muted">Assets with unverified findings are classified as Assessed With Risk and remain excluded from Accepted Risk until verified.</p>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Risk presence</th>
                    <th>Coverage state</th>
                    <th>View maxima</th>
                  </tr>
                </thead>
                <tbody>
                  {assetSummaries.map((asset, idx) => {
                    const assetMax = Array.isArray(asset.maxima) ? asset.maxima as MaxBucket[] : [];
                    const assetName = typeof asset.asset_name === "string" && asset.asset_name ? asset.asset_name : null;
                    const assetType = typeof asset.asset_type === "string" && asset.asset_type ? asset.asset_type : null;
                    const assetDetail = typeof asset.asset_detail === "string" && asset.asset_detail ? asset.asset_detail : null;
                    const coverageState = String(asset.coverage_state ?? "");
                    const isAssessedClean = coverageState === "assessed_clean";
                    const hasRisk = asset.risk_presence === "risk_present";
                    return <tr key={String(asset.asset_id || idx)}>
                      <td>
                        <div>
                          <strong>{assetName || formatValue(asset.asset_id)}</strong>
                          {assetType ? <> <span className="origin-pill">{titleCase(assetType)}</span></> : null}
                          {assetDetail ? <span className="muted"> · {assetDetail}</span> : null}
                        </div>
                        {assetName ? <div className="mono muted">{formatValue(asset.asset_id)}</div> : null}
                      </td>
                      <td>
                        {hasRisk ? (
                          <StatusBadge value="risk_present" />
                        ) : isAssessedClean ? (
                          <StatusBadge value="assessed_clean" />
                        ) : (
                          <StatusBadge value="none_identified" />
                        )}
                      </td>
                      <td><StatusBadge value={asset.coverage_state} /></td>
                      <td>
                        {assetMax.length
                          ? assetMax.map((m) => `${titleCase(m.view)}: ${formatBounds(m)}`).join(" | ")
                          : isAssessedClean
                            ? "No risk findings (assessed clean)"
                            : "Unavailable (no scored findings)"}
                      </td>
                    </tr>;
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        <div className="notice">
          <strong>Interpretation</strong>
          <span>Accepted and potential-unverified states are preserved separately from the API. No client-side risk score is calculated.</span>
        </div>
      </div>
    )}
  </section>;
}

function Metric({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return <div className="metric-card"><span>{icon}</span><small>{label}</small><strong>{value}</strong></div>;
}
