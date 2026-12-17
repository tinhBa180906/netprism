import { useMemo, useState } from "react";
import { Eye, Pause, Play, RotateCcw, Search } from "lucide-react";
import type { FlowPrediction } from "../types/netprism";
import {
  filterLiveFlows,
  formatBehaviorLabel,
  formatLatencyMs,
  type LiveFlowFilters,
} from "../utils/telemetry";
import {
  AlertLevelBadge,
  AnonymityBadge,
  ProtocolBadge,
  RiskScoreBar,
} from "./StatusBadges";

interface LiveFlowsViewProps {
  liveFlows: FlowPrediction[];
  onSelectFlow: (flow: FlowPrediction) => void;
}

const DEFAULT_FILTERS: LiveFlowFilters = {
  search: "",
  alertLevel: "all",
  anonymity: "all",
  protocol: "all",
};

function formatShortTime(isoStr: string): string {
  const parsed = new Date(isoStr);
  if (Number.isNaN(parsed.getTime())) {
    return isoStr;
  }
  return parsed.toLocaleTimeString();
}

export function LiveFlowsView({ liveFlows, onSelectFlow }: LiveFlowsViewProps) {
  const [filters, setFilters] = useState<LiveFlowFilters>(DEFAULT_FILTERS);
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [pausedSnapshot, setPausedSnapshot] = useState<FlowPrediction[] | null>(null);

  const activeSource = isPaused && pausedSnapshot !== null ? pausedSnapshot : liveFlows;

  const newSincePause = useMemo(() => {
    if (!isPaused || pausedSnapshot === null) {
      return 0;
    }
    const snapshotIds = new Set(pausedSnapshot.map((f) => f.flow_id));
    return liveFlows.filter((f) => !snapshotIds.has(f.flow_id)).length;
  }, [isPaused, pausedSnapshot, liveFlows]);

  const filteredFlows = useMemo(
    () => filterLiveFlows(activeSource, filters),
    [activeSource, filters],
  );

  const handleTogglePause = () => {
    if (isPaused) {
      setIsPaused(false);
      setPausedSnapshot(null);
    } else {
      setPausedSnapshot(liveFlows);
      setIsPaused(true);
    }
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-1 flex-wrap items-center gap-2.5">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={filters.search}
              onChange={(e) => setFilters((prev) => ({ ...prev, search: e.target.value }))}
              placeholder="Search IP, port, flow ID, behavior..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-9 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by alert level"
            value={filters.alertLevel}
            onChange={(e) =>
              setFilters((prev) => ({
                ...prev,
                alertLevel: e.target.value as LiveFlowFilters["alertLevel"],
              }))
            }
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">Alert: All</option>
            <option value="normal">Normal</option>
            <option value="suspicious">Suspicious</option>
            <option value="high">High</option>
          </select>

          <select
            aria-label="Filter by anonymity"
            value={filters.anonymity}
            onChange={(e) => setFilters((prev) => ({ ...prev, anonymity: e.target.value }))}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">Anonymity: All</option>
            <option value="normal">Normal</option>
            <option value="vpn">VPN</option>
            <option value="tor">Tor</option>
          </select>

          <select
            aria-label="Filter by protocol"
            value={filters.protocol}
            onChange={(e) => setFilters((prev) => ({ ...prev, protocol: e.target.value }))}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">Proto: All</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
          </select>
        </div>

        <div className="flex items-center gap-3">
          <span className="font-mono text-xs text-slate-400">
            Showing {filteredFlows.length} of {activeSource.length} buffered
          </span>

          <button
            type="button"
            onClick={handleTogglePause}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ring-1 transition-colors ${
              isPaused
                ? "bg-amber-500/15 text-amber-200 ring-amber-500/40 hover:bg-amber-500/25"
                : "bg-slate-800 text-slate-200 ring-slate-700 hover:bg-slate-700"
            }`}
          >
            {isPaused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {isPaused ? "Resume Feed" : "Pause Feed"}
            {isPaused && newSincePause > 0 && (
              <span className="rounded-full bg-amber-500/30 px-1.5 font-mono text-[11px]">
                +{newSincePause}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        {activeSource.length === 0 ? (
          <div className="flex h-64 items-center justify-center text-sm text-slate-500">
            Waiting for live or replay flows...
          </div>
        ) : filteredFlows.length === 0 ? (
          <div className="flex h-64 flex-col items-center justify-center gap-3 text-sm text-slate-400">
            <p>No buffered flows match your active filters.</p>
            <button
              type="button"
              onClick={() => setFilters(DEFAULT_FILTERS)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                  <th className="px-4 py-3 font-medium">Time</th>
                  <th className="px-4 py-3 font-medium">Endpoint (Src &rarr; Dst)</th>
                  <th className="px-4 py-3 font-medium">Proto</th>
                  <th className="px-4 py-3 font-medium">Anonymity</th>
                  <th className="px-4 py-3 font-medium">Behavior</th>
                  <th className="px-4 py-3 font-medium">Risk Score</th>
                  <th className="px-4 py-3 font-medium">Alert</th>
                  <th className="px-4 py-3 font-medium">Latency</th>
                  <th className="px-4 py-3 text-right font-medium">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredFlows.map((flow) => {
                  const borderAccent =
                    flow.alert_level === "high"
                      ? "border-l-2 border-l-rose-500"
                      : flow.alert_level === "suspicious"
                        ? "border-l-2 border-l-amber-500"
                        : "";

                  return (
                    <tr
                      key={flow.flow_id}
                      onClick={() => onSelectFlow(flow)}
                      className={`cursor-pointer transition-colors hover:bg-slate-800/50 ${borderAccent}`}
                    >
                      <td className="px-4 py-2.5 font-mono whitespace-nowrap text-slate-400">
                        {formatShortTime(flow.predicted_at_utc)}
                      </td>
                      <td className="px-4 py-2.5 font-mono whitespace-nowrap text-slate-200">
                        {flow.src_ip}:{flow.src_port} &rarr; {flow.dst_ip}:{flow.dst_port}
                      </td>
                      <td className="px-4 py-2.5">
                        <ProtocolBadge protocol={flow.protocol} />
                      </td>
                      <td className="px-4 py-2.5">
                        <AnonymityBadge label={flow.anonymity.label} />
                      </td>
                      <td className="px-4 py-2.5 text-slate-200">
                        {formatBehaviorLabel(flow.behavior.label)}
                      </td>
                      <td className="px-4 py-2.5">
                        <RiskScoreBar score={flow.anomaly.risk_score} />
                      </td>
                      <td className="px-4 py-2.5">
                        <AlertLevelBadge level={flow.alert_level} />
                      </td>
                      <td className="px-4 py-2.5 font-mono whitespace-nowrap text-slate-400">
                        {formatLatencyMs(flow.inference_latency_ms)}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-1 text-[11px] text-cyan-300">
                          <Eye className="h-3 w-3" />
                          Details
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
