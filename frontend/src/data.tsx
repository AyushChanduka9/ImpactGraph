import { createContext, ReactNode, useContext } from "react";
import { api } from "./api/client";
import type { Control, DatasetInfo, GraphData, Scenario } from "./api/types";
import { ErrorBox, Spinner, useAsync } from "./components/ui";

export interface Core { graph: GraphData; dataset: DatasetInfo; scenarios: Scenario[]; controls: Control[]; reload: () => void }
const Ctx = createContext<Core | null>(null);
export const useCore = () => { const c = useContext(Ctx); if (!c) throw new Error("no core data"); return c; };

/** Loads graph, dataset info, scenarios and controls once from the backend; `reload` refetches after an SBOM import/delete. */
export function CoreProvider({ children }: { children: ReactNode }) {
  const a = useAsync(async () => {
    const [graph, dataset, scenarios, controls] = await Promise.all([api.graph(), api.dataset(), api.scenarios(), api.controls()]);
    return { graph, dataset, scenarios, controls };
  });
  if (a.error && !a.data) return <div className="main"><h1>ImpactGraph</h1><p className="muted">The backend could not be reached.</p><ErrorBox error={a.error} onRetry={a.reload} /><pre className="faint mono">cd backend{"\n"}python -m uvicorn impactgraph.api.main:app --port 8000</pre></div>;
  if (!a.data) return <div className="main"><Spinner label="Loading graph from the backend…" /></div>;
  return <Ctx.Provider value={{ ...a.data, reload: a.reload }}>{children}</Ctx.Provider>;
}
