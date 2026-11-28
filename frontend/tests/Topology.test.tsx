import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { TopologyView } from "../src/components/topology/TopologyView";

describe("topology visualization", () => {
  it("renders backend-provided nodes and edges", () => {
    render(<TopologyView nodes={[{ id: "entry", label: "Entry", is_entry_point: true }, { id: "db", label: "Database", is_protected_target: true }]} edges={[{ source: "entry", target: "db" }]} />);
    expect(screen.getByText("Entry")).toBeInTheDocument();
    expect(screen.getByText("Database")).toBeInTheDocument();
  });
});
