import { AlertTriangle, LoaderCircle, Plus } from "lucide-react";
import { Link } from "react-router-dom";

export function LoadingState({ label = "Loading backend data…" }: { label?: string }) { return <div className="state"><LoaderCircle className="spin" size={20} />{label}</div>; }
export function ErrorState({ message, retry }: { message: string; retry?: () => void }) { return <div className="state state-error"><AlertTriangle size={20} /><span>{message}</span>{retry && <button className="button button-secondary" onClick={retry}>Retry</button>}</div>; }
export function EmptyState({ title, description, action }: { title: string; description: string; action?: boolean }) { return <div className="empty-state"><div className="empty-icon">{action ? <Plus size={24} /> : "∅"}</div><h3>{title}</h3><p>{description}</p>{action && <Link className="button button-primary" to="/assessments/new">Create assessment</Link>}</div>; }
