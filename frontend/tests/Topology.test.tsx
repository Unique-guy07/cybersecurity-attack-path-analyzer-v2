import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { TopologyView } from "../src/components/topology/TopologyView";
import { TopologyPage } from "../src/pages/TopologyPage";

function jsonResp(body: unknown) {
  return {
    ok: true,
    status: 200,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

describe("topology visualization", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("renders backend-provided nodes and edges", () => {
    render(<TopologyView nodes={[{ id: "entry", label: "Entry", is_entry_point: true }, { id: "db", label: "Database", is_protected_target: true }]} edges={[{ source: "entry", target: "db" }]} />);
    expect(screen.getByText("Entry")).toBeInTheDocument();
    expect(screen.getByText("Database")).toBeInTheDocument();
  });

  it("isolates a selected path, handles shared transitions, switches paths, and restores all paths", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/topology")) {
          return jsonResp({
            assessment_id: "a1",
            nodes: [
              { id: "n1", label: "Entry", node_type: "host", is_entry_point: true },
              { id: "n2", label: "Pivot", node_type: "host" },
              { id: "n3", label: "DB1", node_type: "host", is_protected_target: true },
              { id: "n4", label: "DB2", node_type: "host", is_protected_target: true },
              { id: "n5", label: "Unrelated", node_type: "host" },
            ],
            edges: [
              { source: "n1", target: "n2", transition_id: "t-shared", label: "Shared Hop" },
              { source: "n2", target: "n3", transition_id: "t-db1", label: "To DB1" },
              { source: "n2", target: "n4", transition_id: "t-db2", label: "To DB2" },
              { source: "n2", target: "n5", transition_id: "t-other", label: "To Unrelated" },
            ],
          });
        }
        return jsonResp({
          assessment_id: "a1",
          paths: [
            {
              path_id: "path-1",
              node_ids: ["n1", "n2", "n3"],
              hops: [
                { source_node_id: "n1", target_node_id: "n2", representative_transition: { transition_id: "t-shared", label: "Shared Hop" } },
                { source_node_id: "n2", target_node_id: "n3", representative_transition: { transition_id: "t-db1", label: "To DB1" } },
              ],
            },
            {
              path_id: "path-2",
              node_ids: ["n1", "n2", "n4"],
              hops: [
                { source_node_id: "n1", target_node_id: "n2", representative_transition: { transition_id: "t-shared", label: "Shared Hop" } },
                { source_node_id: "n2", target_node_id: "n4", representative_transition: { transition_id: "t-db2", label: "To DB2" } },
              ],
            },
          ],
        });
      })
    );

    const { unmount } = render(
      <MemoryRouter initialEntries={["/assessments/a1/topology?path=path-1"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/topology" element={<TopologyPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText("Entry")).toBeInTheDocument();
    expect(screen.getByText("Pivot")).toBeInTheDocument();
    expect(screen.getByText("DB1")).toBeInTheDocument();
    expect(screen.queryByText("DB2")).not.toBeInTheDocument();
    expect(screen.queryByText("Unrelated")).not.toBeInTheDocument();
    expect(screen.getByText("3 nodes · 2 edges")).toBeInTheDocument();

    // Clear selection restores all nodes and edges
    fireEvent.click(screen.getByRole("button", { name: /show all paths/i }));
    expect(await screen.findByText("DB2")).toBeInTheDocument();
    expect(screen.getByText("Unrelated")).toBeInTheDocument();
    expect(screen.getByText("5 nodes · 4 edges")).toBeInTheDocument();

    // Switch to path-2
    unmount();
    render(
      <MemoryRouter initialEntries={["/assessments/a1/topology?path=path-2"]}>
        <Routes>
          <Route path="/assessments/:assessmentId/topology" element={<TopologyPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("DB2")).toBeInTheDocument();
    expect(screen.queryByText("DB1")).not.toBeInTheDocument();
    expect(screen.getByText("3 nodes · 2 edges")).toBeInTheDocument();
  });
});
