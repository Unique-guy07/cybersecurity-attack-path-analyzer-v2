import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../src/App";

const listResponse = { assessments: [] };

beforeEach(() => { vi.restoreAllMocks(); vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, headers: new Headers({ "content-type": "application/json" }), json: async () => listResponse })); });

describe("application shell", () => {
  it("renders an empty dashboard and navigates to assessment intake", async () => {
    const user = userEvent.setup(); render(<App />);
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    await user.click(screen.getAllByRole("link", { name: /new assessment/i })[0]);
    expect(screen.getByRole("heading", { name: "New assessment" })).toBeInTheDocument();
    expect(screen.getByText("Legacy Network Mode")).toBeInTheDocument();
    expect(screen.getByText("Full Security Assessment")).toBeInTheDocument();
  });
});
