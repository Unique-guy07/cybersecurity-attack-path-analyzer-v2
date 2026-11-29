export type AssessmentMode = "legacy_network" | "security_assessment";
export type DataOrigin = "uploaded" | "simulated" | "live_collected";

export interface Assessment {
  assessment_id: string;
  name: string;
  assessment_mode: AssessmentMode;
  data_origin: DataOrigin;
  status: "pending" | "running" | "completed" | "failed" | string;
  granularity?: string | null;
  scope?: string[];
  created_at: string;
  updated_at: string;
  error_message?: string | null;
  warnings?: string[];
  [key: string]: unknown;
}

export interface AssessmentList { assessments: Assessment[] }
export interface CreateAssessmentRequest {
  assessment_mode: AssessmentMode;
  name: string;
  operator: string;
  authorization_scope: string[];
  granularity?: "host" | "service";
  scope?: { included: string[]; excluded: string[] };
  network?: Record<string, unknown> | string;
  bundle_json?: Record<string, unknown> | string;
  simulated_fixture?: unknown;
  host_fixture?: unknown;
  targets?: string[];
  entry_points?: Record<string, unknown>[];
  entry_point_hosts?: string[];
  protected_target_hosts?: string[];
  modeled_scenarios?: Record<string, unknown>[];
  modeled_reachability?: Array<{
    source_host: string;
    target_host: string;
    label?: string;
    condition?: string;
    weakness?: string;
  }>;
  scenario_context?: Record<string, unknown>;
  config?: { max_paths: number; max_depth?: number; title?: string; context?: string[] };
  live_collection?: boolean;
}

export interface HealthResponse {
  status: string;
  service?: string;
  version: string;
  live_collection_enabled?: boolean;
  vulnerability_source_configured?: boolean;
}

export interface CriticalNodeImpact {
  node_id: string;
  baseline_targets?: string[];
  retained_targets?: string[];
  lost_targets?: string[];
  impact_count: number;
  is_critical: boolean;
}

export interface CriticalEdgeImpact {
  source: string;
  target: string;
  baseline_targets?: string[];
  retained_targets?: string[];
  lost_targets?: string[];
  impact_count: number;
  is_critical: boolean;
}

export interface TopologyNode { id: string; label?: string; node_type?: string; is_entry_point?: boolean; is_protected_target?: boolean; [key: string]: unknown }
export interface TopologyEdge { source: string; target: string; [key: string]: unknown }
export interface TopologyResponse { assessment_id: string; nodes: TopologyNode[]; edges: TopologyEdge[]; warnings?: string[] }
export interface PathsResponse {
  assessment_id: string;
  paths: Record<string, unknown>[];
  critical_nodes?: CriticalNodeImpact[];
  critical_edges?: CriticalEdgeImpact[];
  warnings?: string[];
}
export interface FindingsResponse { assessment_id: string; findings: Record<string, unknown>[]; warnings?: string[] }
export interface RiskSummaryResponse { assessment_id: string; summary: Record<string, unknown> | null; warnings?: string[] }
export interface RecommendationsResponse { assessment_id: string; recommendations: Record<string, unknown>[]; warnings?: string[] }
export interface SimulationResponse {
  simulation_id: string;
  assessment_id: string;
  status: string;
  disclaimer: string;
  result: Record<string, unknown>;
  delta_summary?: Record<string, unknown>;
}

export interface SimulationRequest {
  disabled_nodes: string[];
  disabled_edges: [string, string][];
  actions: Array<{
    action_type: string;
    label: string;
    target_asset_ids: string[];
    target_service_ids: string[];
    target_finding_ids: string[];
    target_transition_ids: string[];
    condition_overrides: Record<string, boolean>;
    rationale: string;
  }>;
  max_paths: number;
  max_depth?: number;
}

export interface ApiErrorShape { error?: { code?: string; message?: string; details?: unknown } }
