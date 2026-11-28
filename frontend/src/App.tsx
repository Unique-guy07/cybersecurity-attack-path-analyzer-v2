import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { AssessmentFrame } from "./pages/AssessmentFrame";
import { DashboardPage } from "./pages/DashboardPage";
import { NewAssessmentPage } from "./pages/NewAssessmentPage";
import { TopologyPage } from "./pages/TopologyPage";
import { PathsPage } from "./pages/PathsPage";
import { FindingsPage } from "./pages/FindingsPage";
import { RiskPage } from "./pages/RiskPage";
import { SimulationsPage } from "./pages/SimulationsPage";
import { RecommendationsPage } from "./pages/RecommendationsPage";
import { ReportsPage } from "./pages/ReportsPage";

export default function App() { return <BrowserRouter><Routes><Route element={<AppShell />}><Route index element={<DashboardPage />} /><Route path="assessments/new" element={<NewAssessmentPage />} /><Route path="assessments/:assessmentId" element={<AssessmentFrame />}><Route index element={<Navigate to="topology" replace />} /><Route path="topology" element={<TopologyPage />} /><Route path="paths" element={<PathsPage />} /><Route path="findings" element={<FindingsPage />} /><Route path="risk" element={<RiskPage />} /><Route path="simulations" element={<SimulationsPage />} /><Route path="recommendations" element={<RecommendationsPage />} /><Route path="reports" element={<ReportsPage />} /></Route><Route path="*" element={<Navigate to="/" replace />} /></Route></Routes></BrowserRouter>; }
