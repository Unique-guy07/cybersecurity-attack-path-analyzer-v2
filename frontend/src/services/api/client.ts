import type { ApiErrorShape } from "../../types/api";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000/api/v1").replace(/\/$/, "");

export class ApiClientError extends Error {
  status: number;
  code?: string;
  details?: unknown;
  constructor(message: string, status: number, shape?: ApiErrorShape) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = shape?.error?.code;
    this.details = shape?.error?.details;
  }
}

async function request<T>(path: string, init: RequestInit = {}, timeoutMs = 15000): Promise<T> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`${API_BASE_URL}${path}`, { ...init, signal: controller.signal, headers: { ...(init.body instanceof FormData ? {} : { "Content-Type": "application/json" }), ...init.headers } });
    const contentType = response.headers.get("content-type") || "";
    const body = contentType.includes("application/json") ? await response.json() : await response.text();
    if (!response.ok) {
      const shape = typeof body === "object" ? body as ApiErrorShape : undefined;
      throw new ApiClientError(shape?.error?.message || `Request failed with HTTP ${response.status}`, response.status, shape);
    }
    return body as T;
  } catch (error) {
    if (error instanceof ApiClientError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") throw new ApiClientError("The request timed out", 408);
    throw new ApiClientError("The backend is unavailable. Check that the FastAPI server is running.", 0);
  } finally {
    window.clearTimeout(timeout);
  }
}

export const apiClient = {
  baseUrl: API_BASE_URL,
  health: () => request<import("../../types/api").HealthResponse>("/health"),
  assessments: () => request<import("../../types/api").AssessmentList>("/assessments"),
  assessment: (id: string) => request<import("../../types/api").Assessment>(`/assessments/${encodeURIComponent(id)}`),
  createAssessment: (payload: import("../../types/api").CreateAssessmentRequest, file?: File) => {
    if (file) {
      const data = new FormData();
      data.append("payload", JSON.stringify(payload));
      data.append("nmap_xml", file, file.name);
      return request<import("../../types/api").Assessment>("/assessments", { method: "POST", body: data });
    }
    return request<import("../../types/api").Assessment>("/assessments", { method: "POST", body: JSON.stringify(payload) });
  },
  topology: (id: string) => request<import("../../types/api").TopologyResponse>(`/assessments/${encodeURIComponent(id)}/topology`),
  paths: (id: string) => request<import("../../types/api").PathsResponse>(`/assessments/${encodeURIComponent(id)}/paths`),
  findings: (id: string) => request<import("../../types/api").FindingsResponse>(`/assessments/${encodeURIComponent(id)}/findings`),
  riskSummary: (id: string) => request<import("../../types/api").RiskSummaryResponse>(`/assessments/${encodeURIComponent(id)}/risk-summary`),
  recommendations: (id: string) => request<import("../../types/api").RecommendationsResponse>(`/assessments/${encodeURIComponent(id)}/recommendations`),
  simulate: (id: string, payload: import("../../types/api").SimulationRequest) => request<import("../../types/api").SimulationResponse>(`/assessments/${encodeURIComponent(id)}/simulations`, { method: "POST", body: JSON.stringify(payload) }),
  report: async (id: string, format: "json" | "text") => {
    const body = await request<unknown>(`/assessments/${encodeURIComponent(id)}/reports/export?format=${format}`);
    return typeof body === "string" ? body : JSON.stringify(body, null, 2);
  },
};
