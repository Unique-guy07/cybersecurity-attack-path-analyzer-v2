import { Outlet, useParams } from "react-router-dom";
import { apiClient } from "../services/api/client";
import { useApi } from "../hooks/useApi";
import { AssessmentHeader } from "../components/layout/AssessmentHeader";
import { ErrorState, LoadingState } from "../components/common/States";

export function AssessmentFrame() {
  const { assessmentId = "" } = useParams();
  const result = useApi(() => apiClient.assessment(assessmentId), [assessmentId]);
  if (result.loading) return <div className="page"><LoadingState label="Loading assessment…" /></div>;
  if (result.error || !result.data) return <div className="page"><ErrorState message={result.error?.status === 404 ? "This assessment is no longer available. The backend keeps records in process memory." : result.error?.message || "Assessment could not be loaded."} retry={() => void result.reload()} /></div>;
  return <div className="page"><AssessmentHeader assessment={result.data} /><Outlet context={{ assessment: result.data }} /></div>;
}
