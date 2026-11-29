import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";
import { AssessmentFrame } from "../src/pages/AssessmentFrame";
import { FindingsPage } from "../src/pages/FindingsPage";
import { RecommendationsPage } from "../src/pages/RecommendationsPage";
import { RiskPage } from "../src/pages/RiskPage";
import { SimulationsPage } from "../src/pages/SimulationsPage";

function jsonResp(body: unknown, ok = true, status = 200) {
  return {
    ok,
    status,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

describe("M15.5 frontend workflows and safety rendering", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("maps M8 Finding fields accurately and preserves unverified status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResp({
          assessment_id: "a1",
          findings: [
            {
              finding_id: "f-001",
              subject_asset_ids: ["asset-web"],
              title: "CVE-2021-41773",
              explanation: "Path traversal flaw",
              evidence_type: "inferred",
              confidence: "high",
              verification_status: "unverified",
              supporting_observation_ids: ["obs-1"],
              evidence_ids: ["ev-1"],
              severity: "high",
              finding_type: "vulnerability",
            },
          ],
        })
      )
    );
    render(
      <MemoryRouter initialEntries={["/assessments/a1/findings"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/findings" element={<FindingsPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("CVE-2021-41773")).toBeInTheDocument();
    expect(screen.getByText("Path traversal flaw")).toBeInTheDocument();
    expect(screen.getByText("asset-web")).toBeInTheDocument();
    expect(screen.getByText("Unverified")).toBeInTheDocument();
  });

  it("keeps ACCEPTED and POTENTIAL_UNVERIFIED risk panels separate", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResp({
          assessment_id: "a1",
          summary: {
            calculation_version: "m13-v2",
            accepted_maxima: [{ view: "accepted", dimension: "technical", minimum: null, maximum: null, score_status: "unavailable" }],
            potential_unverified_maxima: [{ view: "potential_unverified", dimension: "technical", minimum: 80, maximum: 80, score_status: "complete" }],
            maxima: [{ view: "potential_unverified", dimension: "technical", minimum: 80, maximum: 80, score_status: "complete" }],
            asset_summaries: [],
            coverage_counts: { assessment_incomplete: 2 },
            rejected_counts: { rejected_scores: 0 },
          },
        })
      )
    );
    render(
      <MemoryRouter initialEntries={["/assessments/a1/risk"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/risk" element={<RiskPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("Confirmed Risk (ACCEPTED)")).toBeInTheDocument();
    expect(screen.getByText("Potential Risk (POTENTIAL_UNVERIFIED)")).toBeInTheDocument();
    expect(screen.getByText("80.0 (Complete)")).toBeInTheDocument();
  });

  it("distinguishes none identified from confirmed low and assessed clean and renders asset metadata", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResp({
          assessment_id: "a1",
          warnings: [
            "Vulnerability intelligence source is unavailable: no NVD cache or vulnerability provider configured in offline mode. Vulnerability correlation was not performed.",
          ],
          summary: {
            calculation_version: "m13-v2",
            accepted_maxima: [{ view: "accepted", dimension: "technical", minimum: null, maximum: null, score_status: "unavailable" }],
            potential_unverified_maxima: [{ view: "potential_unverified", dimension: "technical", minimum: null, maximum: null, score_status: "unavailable" }],
            maxima: [],
            asset_summaries: [
              {
                asset_id: "host-uuid-1",
                asset_name: "localhost (127.0.0.1)",
                asset_type: "host",
                risk_presence: "none",
                coverage_state: "assessment_incomplete",
                maxima: [],
              },
              {
                asset_id: "svc-uuid-1",
                asset_name: "mysql (3306/tcp) — MySQL 8.0.46",
                asset_type: "service",
                asset_detail: "localhost",
                risk_presence: "none",
                coverage_state: "assessed_clean",
                maxima: [],
              },
            ],
            coverage_counts: { assessment_incomplete: 1, assessed_clean: 1 },
            rejected_counts: { rejected_scores: 0 },
          },
        })
      )
    );
    render(
      <MemoryRouter initialEntries={["/assessments/a1/risk"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/risk" element={<RiskPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("localhost (127.0.0.1)")).toBeInTheDocument();
    expect(screen.getByText("mysql (3306/tcp) — MySQL 8.0.46")).toBeInTheDocument();
    expect(screen.getByText(/vulnerability intelligence source is unavailable/i)).toBeInTheDocument();
    const noneBadge = screen.getByText("None Identified");
    expect(noneBadge).toHaveClass("badge-info");
    expect(noneBadge).not.toHaveClass("badge-safe");
    expect(screen.queryByText("Low")).not.toBeInTheDocument();
    const cleanBadges = screen.getAllByText("Assessed Clean");
    expect(cleanBadges.length).toBeGreaterThanOrEqual(1);
    expect(cleanBadges[0]).toHaveClass("badge-safe");
  });

  it("renders M14 recommendations and simulation safety disclaimer with UNVERIFIED status", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/recommendations")) {
        return jsonResp({
          assessment_id: "a1",
          recommendations: [
            {
              recommendation_id: "rec-1",
              rank: 1,
              action: {
                action_type: "patch_finding",
                label: "Patch CVE-2021-41773",
                rationale: "Mitigate vulnerability finding",
                target_finding_ids: ["00000000-0000-4000-8000-000000000401"],
              },
              technical_peak_reduction: 20,
              paths_eliminated_or_blocked: 1,
              verification_status: "unverified",
              simulation_disclaimer: "Simulated mitigation analysis only; no real system configuration was changed or verified.",
            },
          ],
        });
      }
      if (url.endsWith("/simulations")) {
        return jsonResp(
          {
            simulation_id: "sim-1",
            assessment_id: "a1",
            status: "completed",
            disclaimer: "Simulated mitigation analysis only; no real system configuration was changed or verified.",
            delta_summary: { paths_eliminated_or_blocked: 1, baseline_technical_peak: 100, mitigated_technical_peak: 80, technical_peak_reduction: 20 },
            result: { verification_status: "unverified", target_outcomes: [] },
          },
          true,
          201
        );
      }
      if (url.endsWith("/findings")) return jsonResp({ assessment_id: "a1", findings: [] });
      if (url.endsWith("/paths")) return jsonResp({ assessment_id: "a1", paths: [] });
      return jsonResp({
        assessment_id: "a1",
        name: "Security",
        assessment_mode: "security_assessment",
        data_origin: "uploaded",
        status: "completed",
        created_at: "2026-11-29T00:00:00+00:00",
        updated_at: "2026-11-29T00:00:00+00:00",
      });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <MemoryRouter initialEntries={["/assessments/a1/recommendations"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/recommendations" element={<RecommendationsPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("#1 Patch CVE-2021-41773")).toBeInTheDocument();

    render(
      <MemoryRouter initialEntries={["/assessments/a1/simulations"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/simulations" element={<SimulationsPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("Simulated mitigation analysis only; no real system configuration was changed or verified.")).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText("e.g. Block exposed service"), { target: { value: "Block edge" } });
    fireEvent.change(screen.getByPlaceholderText("UUIDs from backend results"), { target: { value: "00000000-0000-4000-8000-000000000401" } });
    fireEvent.click(screen.getByRole("button", { name: /run hypothetical simulation/i }));
    expect(await screen.findByText("Simulation result")).toBeInTheDocument();
    expect(screen.getAllByText("UNVERIFIED").length).toBeGreaterThanOrEqual(1);
  });

  it("handles 404 state-loss cleanly without infinite loading", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResp({ error: { code: "assessment_not_found", message: "Assessment was not found" } }, false, 404)
      )
    );
    render(
      <MemoryRouter initialEntries={["/assessments/lost-id/topology"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/*" element={<AssessmentFrame />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText(/process memory/i)).toBeInTheDocument();
  });

  it("hides security-only navigation and exposes legacy Simulations in legacy mode", async () => {
    window.history.pushState({}, "", "/assessments/legacy-1/topology");
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/health")) return jsonResp({ status: "ok", version: "0.15.2", live_collection_enabled: false });
        if (url.endsWith("/topology")) return jsonResp({ assessment_id: "legacy-1", nodes: [], edges: [] });
        if (url.endsWith("/paths")) return jsonResp({ assessment_id: "legacy-1", paths: [] });
        return jsonResp({
          assessment_id: "legacy-1",
          name: "Legacy",
          assessment_mode: "legacy_network",
          data_origin: "uploaded",
          status: "completed",
          created_at: "2026-11-29T00:00:00+00:00",
          updated_at: "2026-11-29T00:00:00+00:00",
        });
      })
    );
    render(<App />);
    expect(await screen.findByRole("link", { name: /simulations/i })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /findings/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /risk analysis/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /recommendations/i })).not.toBeInTheDocument();
  });

  it("distinguishes missing vulnerability source from clean findings empty states", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResp({
          assessment_id: "a1",
          findings: [],
          warnings: [
            "Vulnerability intelligence source is unavailable: no NVD cache or vulnerability provider configured.",
          ],
        })
      )
    );
    render(
      <MemoryRouter initialEntries={["/assessments/a1/findings"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/findings" element={<FindingsPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("Required vulnerability evidence unavailable")).toBeInTheDocument();
  });

  it("rejects raw IP addresses in SimulationsPage and suggests transition UUIDs from paths", async () => {
    const validTid = "11111111-1111-4111-8111-111111111111";
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/topology")) {
        return jsonResp({
          assessment_id: "a1",
          nodes: [
            { id: "n1", label: "web-01" },
            { id: "n2", label: "db-01" },
          ],
          edges: [],
        });
      }
      if (url.endsWith("/paths")) {
        return jsonResp({
          assessment_id: "a1",
          paths: [
            {
              path_id: "p1",
              hops: [
                {
                  source_node_id: "n1",
                  target_node_id: "n2",
                  representative_transition: {
                    transition_id: validTid,
                    label: "Exploit CVE-2023-48795 on ssh:22",
                  },
                },
              ],
            },
          ],
        });
      }
      if (url.endsWith("/findings")) return jsonResp({ assessment_id: "a1", findings: [] });
      if (url.endsWith("/recommendations")) return jsonResp({ assessment_id: "a1", recommendations: [] });
      return jsonResp({ assessment_id: "a1", assessment_mode: "security_assessment" });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <MemoryRouter initialEntries={["/assessments/a1/simulations"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/simulations" element={<SimulationsPage />} />
        </Routes>
      </MemoryRouter>
    );

    const chip = await screen.findByRole("button", { name: /Exploit CVE-2023-48795 on ssh:22 \[web-01 → db-01\]/i });
    fireEvent.change(screen.getByPlaceholderText(/e\.g\. Block exposed service/i), { target: { value: "Block SSH" } });
    fireEvent.change(screen.getByPlaceholderText(/UUIDs from backend results/i), { target: { value: "172.16.50.10" } });
    fireEvent.click(screen.getByRole("button", { name: /run hypothetical simulation/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/requires backend UUIDs/i);
    expect(fetchMock).not.toHaveBeenCalledWith(expect.stringContaining("/simulations"), expect.anything());

    fireEvent.change(screen.getByPlaceholderText(/UUIDs from backend results/i), { target: { value: "" } });
    fireEvent.click(chip);
    expect((screen.getByPlaceholderText(/UUIDs from backend results/i) as HTMLInputElement).value).toBe(validTid);
  });
});
