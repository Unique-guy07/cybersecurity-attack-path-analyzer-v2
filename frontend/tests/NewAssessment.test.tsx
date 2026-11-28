import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { BrowserRouter } from "react-router-dom";
import { NewAssessmentPage } from "../src/pages/NewAssessmentPage";

describe("new assessment form", () => {
  it("validates the required name and legacy JSON without contacting the backend", () => {
    const fetchMock = vi.fn(); vi.stubGlobal("fetch", fetchMock);
    render(<BrowserRouter><NewAssessmentPage /></BrowserRouter>);
    fireEvent.click(screen.getByRole("button", { name: /create assessment/i }));
    expect(screen.getByRole("alert")).toHaveTextContent("descriptive name");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
