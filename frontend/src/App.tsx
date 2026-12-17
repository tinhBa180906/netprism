import { useCallback, useEffect, useState } from "react";
import { AlertCircle } from "lucide-react";
import { getFlows, getHealth, getStats } from "./api/client";
import { Sidebar } from "./components/Sidebar";
import { TopHeader } from "./components/TopHeader";
import { useFlowStream } from "./hooks/useFlowStream";
import type { DashboardStats, DashboardView, HealthResponse } from "./types/netprism";

export function App() {
  const [activeView, setActiveView] = useState<DashboardView>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  const {
    connectionState,
    reconnectAttempt,
    liveFlows,
    captureStatus,
    lastMessageAt,
    hydrateInitialFlows,
  } = useFlowStream();

  const refreshBackendState = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [healthData, statsData, flowsData] = await Promise.all([
        getHealth(),
        getStats(),
        getFlows({ limit: 50, offset: 0 }),
      ]);
      setHealth(healthData);
      setStats(statsData);
      setBackendOnline(true);
      hydrateInitialFlows(flowsData.items);
    } catch {
      setBackendOnline(false);
    } finally {
      setIsRefreshing(false);
    }
  }, [hydrateInitialFlows]);

  useEffect(() => {
    void refreshBackendState();
  }, [refreshBackendState]);

  const alertCount =
    (stats?.alert_counts?.suspicious ?? 0) + (stats?.alert_counts?.high ?? 0);

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100 lg:flex-row">
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        liveFlowCount={liveFlows.length}
        alertCount={alertCount}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopHeader
          health={health}
          backendOnline={backendOnline}
          wsState={connectionState}
          reconnectAttempt={reconnectAttempt}
          captureStatus={captureStatus}
          isRefreshing={isRefreshing}
          onRefresh={() => void refreshBackendState()}
        />

        <main className="flex-1 space-y-6 p-6">
          {!backendOnline && (
            <div className="flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
              <div>
                <p className="font-semibold">FastAPI Backend Unreachable</p>
                <p className="mt-1 text-xs text-rose-200/80">
                  Start the backend with{" "}
                  <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono">
                    uvicorn backend.app.main:app --reload
                  </code>{" "}
                  and click Refresh. WebSocket reconnection is running automatically.
                </p>
              </div>
            </div>
          )}

          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-lg font-semibold capitalize text-slate-100">
                  {activeView.replace("_", " ")} Workspace
                </h2>
                <p className="mt-1 text-sm text-slate-400">
                  Dashboard shell hydrated and ready for Phase 4 visualization modules.
                </p>
              </div>
              {lastMessageAt && (
                <span className="font-mono text-xs text-slate-400">
                  Last WS event: {lastMessageAt}
                </span>
              )}
            </div>

            <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <p className="text-xs text-slate-400">Persisted Flows (SQLite)</p>
                <p className="mt-1 font-mono text-2xl font-semibold text-slate-100">
                  {stats?.total_flows ?? 0}
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <p className="text-xs text-slate-400">Live Buffer (Max 300)</p>
                <p className="mt-1 font-mono text-2xl font-semibold text-cyan-300">
                  {liveFlows.length}
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <p className="text-xs text-slate-400">Active Alerts</p>
                <p className="mt-1 font-mono text-2xl font-semibold text-amber-300">
                  {alertCount}
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4">
                <p className="text-xs text-slate-400">Loaded AI Models</p>
                <p className="mt-1 font-mono text-sm font-medium text-emerald-300">
                  {health
                    ? Object.keys(health.models.loaded_models).join(", ") || "None"
                    : "Unavailable"}
                </p>
                {health && health.models.missing_models.length > 0 && (
                  <p className="mt-1 font-mono text-xs text-rose-400">
                    Missing: {health.models.missing_models.join(", ")}
                  </p>
                )}
              </div>
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}

export default App;
