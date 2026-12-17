import { useCallback, useEffect, useState } from "react";
import { AlertCircle } from "lucide-react";
import { getFlows, getHealth, getStats } from "./api/client";
import { AlertsView } from "./components/AlertsView";
import { ControlsView } from "./components/ControlsView";
import { FlowDetailDrawer } from "./components/FlowDetailDrawer";
import { LiveFlowsView } from "./components/LiveFlowsView";
import { OverviewView } from "./components/OverviewView";
import { Sidebar } from "./components/Sidebar";
import { TopHeader } from "./components/TopHeader";
import { useFlowStream } from "./hooks/useFlowStream";
import type {
  DashboardStats,
  DashboardView,
  FlowPrediction,
  HealthResponse,
} from "./types/netprism";
import { mergeStatsWithLiveFlow } from "./utils/telemetry";

export function App() {
  const [activeView, setActiveView] = useState<DashboardView>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [selectedFlow, setSelectedFlow] = useState<FlowPrediction | null>(null);

  const handleIncomingFlow = useCallback((flow: FlowPrediction) => {
    setStats((prev) => mergeStatsWithLiveFlow(prev, flow));
  }, []);

  const {
    connectionState,
    reconnectAttempt,
    liveFlows,
    captureStatus,
    clearLiveBuffer,
    hydrateInitialFlows,
  } = useFlowStream({ onFlowReceived: handleIncomingFlow });

  const refreshBackendState = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [healthData, statsData, flowsData] = await Promise.all([
        getHealth(),
        getStats(),
        getFlows({ limit: 100, offset: 0 }),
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

  const refreshHealthAndStats = useCallback(async () => {
    try {
      const [healthData, statsData] = await Promise.all([getHealth(), getStats()]);
      setHealth(healthData);
      setStats(statsData);
      setBackendOnline(true);
    } catch {
      setBackendOnline(false);
    }
  }, []);

  const handleHistoryCleared = useCallback(async () => {
    clearLiveBuffer();
    setSelectedFlow(null);
    await refreshHealthAndStats();
  }, [clearLiveBuffer, refreshHealthAndStats]);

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

          {activeView === "overview" && (
            <OverviewView
              stats={stats}
              liveFlows={liveFlows}
              onSelectFlow={setSelectedFlow}
              onNavigateLiveFlows={() => setActiveView("live_flows")}
            />
          )}

          {activeView === "live_flows" && (
            <LiveFlowsView liveFlows={liveFlows} onSelectFlow={setSelectedFlow} />
          )}

          {activeView === "alerts" && (
            <AlertsView
              stats={stats}
              liveAlertCount={alertCount}
              onSelectFlow={setSelectedFlow}
            />
          )}

          {activeView === "controls" && (
            <ControlsView
              health={health}
              liveCaptureStatus={captureStatus}
              onCaptureActionComplete={refreshHealthAndStats}
              onModelsReloaded={refreshHealthAndStats}
              onHistoryCleared={handleHistoryCleared}
            />
          )}
        </main>
      </div>

      <FlowDetailDrawer flow={selectedFlow} onClose={() => setSelectedFlow(null)} />
    </div>
  );
}

export default App;
