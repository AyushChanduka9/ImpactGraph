import { ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../api/client";

export function Spinner({ label }: { label?: string }) { return <span className="muted"><span className="spin" />{label ?? "Loading…"}</span>; }

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const msg = error instanceof ApiError ? `${error.status ? `HTTP ${error.status}: ` : ""}${error.message}` : error instanceof Error ? error.message : String(error);
  return <div className="err">{msg}{onRetry && <> <button className="btn small" onClick={onRetry}>Retry</button></>}</div>;
}

export function Stat({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return <div className="card stat"><div className="l">{label}</div><div className="v">{value}</div>{sub && <div className="s">{sub}</div>}</div>;
}
export function Card({ title, right, children, className }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return <div className={`card ${className ?? ""}`}>{title && <div className="ch"><h3>{title}</h3>{right}</div>}{children}</div>;
}
export function Empty({ children }: { children: ReactNode }) { return <div className="empty">{children}</div>; }

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: [T, string][]; value: T; onChange: (t: T) => void }) {
  return <div className="tabs">{tabs.map(([k, l]) => <button key={k} className={k === value ? "on" : ""} onClick={() => onChange(k)}>{l}</button>)}</div>;
}

export interface Async<T> { data: T | undefined; error: unknown; loading: boolean; reload: () => void; setData: (d: T) => void }
/** Runs `fn` on mount/deps change; exposes loading and error state (no silent failures). */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = []): Async<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<unknown>();
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const seq = useRef(0);
  useEffect(() => {
    const my = ++seq.current;
    setLoading(true); setError(undefined);
    fn().then((d) => { if (my === seq.current) setData(d); }).catch((e) => { if (my === seq.current) setError(e); }).finally(() => { if (my === seq.current) setLoading(false); });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, loading, reload: useCallback(() => setTick((t) => t + 1), []), setData };
}

/** Wraps a user-triggered async action with busy/error/result state. */
export function useAction<A extends unknown[], R>(fn: (...a: A) => Promise<R>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const [result, setResult] = useState<R>();
  const run = async (...a: A) => {
    setBusy(true); setError(undefined);
    try { const r = await fn(...a); setResult(r); return r; } catch (e) { setError(e); return undefined; } finally { setBusy(false); }
  };
  return { run, busy, error, result, setResult };
}

export const pct = (x: number | null | undefined, d = 1) => (x == null ? "–" : `${(x * 100).toFixed(d)}%`);
export const num = (x: number | null | undefined, d = 2) => (x == null ? "–" : x.toFixed(d));
export const fmtSec = (s: number) => (s < 1 ? `${(s * 1000).toFixed(0)} ms` : `${s.toFixed(2)} s`);

export const TYPE_LABEL: Record<string, string> = {
  external_network: "External network", network_device: "Network device", endpoint_group: "Endpoint group", application: "Application",
  infrastructure_asset: "Infrastructure", database: "Database", vendor: "Vendor", api: "API", cloud_service: "Cloud service", software_dependency: "Package",
};
export const EXTERNAL_TYPES = new Set(["vendor", "api", "cloud_service", "software_dependency", "external_network"]);
