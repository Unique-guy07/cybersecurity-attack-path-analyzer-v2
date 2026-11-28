import { ChevronRight, Database, Upload } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import type { Assessment } from "../../types/api";
import { StatusBadge } from "../common/StatusBadge";

export function AssessmentHeader({ assessment }: { assessment: Assessment }) {
  return <div className="page-heading assessment-heading"><div><div className="breadcrumbs"><Link to="/">Workspace</Link><ChevronRight size={14} />Assessment</div><h1>{assessment.name}</h1><p className="muted mono">{assessment.assessment_id}</p></div><div className="heading-badges"><StatusBadge value={assessment.status} /><span className="mode-pill"><Database size={14} />{assessment.assessment_mode === "legacy_network" ? "Legacy network" : "Full security"}</span><span className="origin-pill"><Upload size={13} />{assessment.data_origin}</span></div></div>;
}

export function useAssessmentId() { return useParams<{ assessmentId: string }>().assessmentId || ""; }
