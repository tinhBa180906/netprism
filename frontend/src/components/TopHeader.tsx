import { Cpu, Radio, RefreshCw, Server, Wifi, WifiOff } from "lucide-react";
import type { CaptureStatus, HealthResponse, WsConnectionState } from "../types/netprism";

interface TopHeaderProps {
  health: HealthResponse | null;
  backendOnline: boolean;
  wsState: WsConnectionState;
  reconnectAttempt: number;
  captureStatus: CaptureStatus | null;
  isRefreshing: boolean;
  onRefresh: () => void;
}

export function TopHeader({
  health,
  backendOnline,
  wsState,
  reconnectAttempt,
  captureStatus,
  isRefreshing,
  onRefresh,
}: TopHeaderProps) {
  const effectiveCapture = captureStatus ?? health?.capture ?? null;
  const loadedCount = health ? Object.keys(health.models.loaded_models).length : 0;
  const modelsReady = health?.models.is_ready ?? false;

  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/60 px-6 py-3.5">
      <div className="flex flex-wrap items-center gap-2.5">
        {/* Backend Status */}
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs ring-1 ${
            backendOnline
              ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
              : "bg-rose-500/10 text-rose-300 ring-rose-500/30"
          }`}
        >
          <Server className="h-3.5 w-3.5" />
          Backend: {backendOnline ? "Online" : "Offline"}
        </span>

        {/* WebSocket State */}
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs ring-1 ${
            wsState === "connected"
              ? "bg-cyan-500/10 text-cyan-300 ring-cyan-500/30"
              : wsState === "reconnecting" || wsState === "connecting"
                ? "bg-amber-500/10 text-amber-300 ring-amber-500/30"
                : "bg-slate-800 text-slate-400 ring-slate-700"
          }`}
        >
          {wsState === "connected" ? (
            <Wifi className="h-3.5 w-3.5" />
          ) : (
            <WifiOff className="h-3.5 w-3.5" />
          )}
          WS:{" "}
          {wsState === "connected"
            ? "Live"
            : wsState === "reconnecting"
              ? `Reconnecting (#${reconnectAttempt})`
              : wsState}
        </span>

        {/* AI Models Readiness */}
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs ring-1 ${
            modelsReady
              ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
              : "bg-amber-500/10 text-amber-300 ring-amber-500/30"
          }`}
        >
          <Cpu className="h-3.5 w-3.5" />
          Models: {modelsReady ? `${loadedCount}/3 Ready` : `${loadedCount}/3 Missing`}
        </span>

        {/* Capture Engine State */}
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 font-mono text-xs ring-1 ${
            effectiveCapture?.is_running
              ? "bg-cyan-500/15 text-cyan-200 ring-cyan-500/40"
              : "bg-slate-800/90 text-slate-300 ring-slate-700"
          }`}
        >
          <Radio
            className={`h-3.5 w-3.5 ${effectiveCapture?.is_running ? "animate-pulse text-cyan-400" : ""}`}
          />
          Capture:{" "}
          {effectiveCapture?.is_running
            ? `Running (${effectiveCapture.mode})`
            : "Idle"}
        </span>
      </div>

      <button
        type="button"
        onClick={onRefresh}
        disabled={isRefreshing}
        className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 disabled:opacity-50"
      >
        <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin" : ""}`} />
        Refresh
      </button>
    </header>
  );
}
