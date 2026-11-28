import { beforeEach, describe, expect, it, vi } from "vitest";
import { apiClient } from "../src/services/api/client";

const payload = {
  assessment_mode: "legacy_network" as const,
  name: "Contract test",
  operator: "test",
  authorization_scope: [],
  network: { schema_version: "1.0", nodes: [], edges: [] },
};

function response(body: unknown, ok = true, status = 200, contentType = "application/json") {
  return { ok, status, headers: new Headers({ "content-type": contentType }), json: async () => body, text: async () => String(body) };
}

describe("centralized API client", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("sends JSON requests using the backend contract", async () => {
    const fetchMock = vi.fn().mockResolvedValue(response({ assessment_id: "a1" }, true, 201));
    vi.stubGlobal("fetch", fetchMock);
    await apiClient.createAssessment(payload);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toContain("/assessments");
    expect((init as RequestInit).method).toBe("POST");
    expect((init as RequestInit).headers).toEqual({ "Content-Type": "application/json" });
    expect(JSON.parse(String((init as RequestInit).body))).toMatchObject(payload);
  });

  it("uses multipart for Nmap XML without overriding the browser boundary", async () => {
    const fetchMock = vi.fn().mockResolvedValue(response({ assessment_id: "a1" }, true, 201));
    vi.stubGlobal("fetch", fetchMock);
    await apiClient.createAssessment(payload, new File(["<nmaprun />"], "scan.xml", { type: "application/xml" }));
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(init.body).toBeInstanceOf(FormData);
    expect(init.headers).toEqual({});
    expect((init.body as FormData).get("payload")).toContain('"assessment_mode":"legacy_network"');
    expect((init.body as FormData).get("nmap_xml")).toBeInstanceOf(File);
  });

  it("preserves safe backend error codes for UI error states", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response({ error: { code: "unsupported_upload_type", message: "Only XML is supported" } }, false, 415)));
    await expect(apiClient.createAssessment(payload, new File(["bad"], "scan.txt"))).rejects.toMatchObject({ status: 415, code: "unsupported_upload_type" });
  });

  it("maps aborted requests to a safe 408 timeout error and network errors to 0", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new DOMException("Aborted", "AbortError")));
    await expect(apiClient.health()).rejects.toMatchObject({ status: 408, message: "The request timed out" });

    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(apiClient.health()).rejects.toMatchObject({ status: 0 });
  });
});
