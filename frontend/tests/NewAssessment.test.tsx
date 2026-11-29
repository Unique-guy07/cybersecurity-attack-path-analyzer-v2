import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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

  it("submits entry_point_hosts, protected_target_hosts, and modeled_reachability for Nmap XML uploads", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 201,
      headers: new Headers({ "content-type": "application/json" }),
      json: async () => ({ assessment_id: "a-xml-1" }),
      text: async () => JSON.stringify({ assessment_id: "a-xml-1" }),
    });
    vi.stubGlobal("fetch", fetchMock);
    render(<BrowserRouter><NewAssessmentPage /></BrowserRouter>);

    fireEvent.change(screen.getByPlaceholderText(/Corporate branch review/i), { target: { value: "IT/OT Demo" } });
    fireEvent.change(screen.getByPlaceholderText(/192\.0\.2\.0\/24/i), { target: { value: "10.50.1.0/24, 10.50.3.0/24" } });
    fireEvent.change(screen.getByPlaceholderText(/172\.16\.50\.10/i), { target: { value: "10.50.1.10" } });
    fireEvent.change(screen.getByPlaceholderText(/172\.16\.50\.13/i), { target: { value: "10.50.3.10" } });
    fireEvent.change(screen.getByPlaceholderText(/10\.50\.1\.10 -> 10\.50\.2\.10/i), { target: { value: "10.50.1.10 -> 10.50.2.10" } });

    const xmlFile = new File(["<nmaprun/>"], "scan.xml", { type: "application/xml" });
    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(fileInput, { target: { files: [xmlFile] } });
    fireEvent.click(screen.getByRole("button", { name: /create assessment/i }));

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const formData = fetchMock.mock.calls[0][1].body as FormData;
    const sentPayload = JSON.parse(String(formData.get("payload")));
    expect(sentPayload.entry_point_hosts).toEqual(["10.50.1.10"]);
    expect(sentPayload.protected_target_hosts).toEqual(["10.50.3.10"]);
    expect(sentPayload.modeled_reachability).toEqual([{ source_host: "10.50.1.10", target_host: "10.50.2.10" }]);
  });
});
