import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Database,
  Eye,
  RefreshCw,
  Search,
} from "lucide-react";
import { ApiError, getAlerts, getFlows } from "../api/client";
import type { AlertLevel, DashboardStats, FlowPrediction } from "../types/netprism";
import { computePaginationMeta } from "../utils/controls";
import { formatAlertReason, formatBehaviorLabel } from "../utils/telemetry";
import {
  AlertLevelBadge,
  AnonymityBadge,
  ProtocolBadge,
  RiskScoreBar,
} from "./StatusBadges";

interface AlertsViewProps {
  stats: DashboardStats | null;
  liveAlertCount: number;
  onSelectFlow: (flow: FlowPrediction) => void;
}

type HistoryMode = "alerts" | "all_flows";

function formatShortTime(isoStr: string): string {
  const parsed = new Date(isoStr);
  if (Number.isNaN(parsed.getTime())) {
    return isoStr;
  }
  return parsed.toLocaleTimeString();
}

export function AlertsView({ stats, liveAlertCount, onSelectFlow }: AlertsViewProps) {
  const [historyMode, setHistoryMode] = useState<HistoryMode>("alerts");
  const [alertLevelFilter, setAlertLevelFilter] = useState<"all" | "suspicious" | "high">("all");
  const [flowAlertFilter, setFlowAlertFilter] = useState<"all" | AlertLevel>("all");
  const [anonymityFilter, setAnonymityFilter] = useState<string>("all");
  const [behaviorFilter, setBehaviorFilter] = useState<string>("all");
  const [protocolFilter, setProtocolFilter] = useState<string>("all");
  const [searchText, setSearchText] = useState<string>("");

  const [limit, setLimit] = useState<number>(25);
  const [offset, setOffset] = useState<number>(0);
  const [refreshNonce, setRefreshNonce] = useState<number>(0);

  const [items, setItems] = useState<FlowPrediction[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [fetchedAlertCount, setFetchedAlertCount] = useState<number>(liveAlertCount);
  const liveAlertCountRef = useRef<number>(liveAlertCount);

  useEffect(() => {
    liveAlertCountRef.current = liveAlertCount;
  }, [liveAlertCount]);

  useEffect(() => {
    let active = true;

    const load = async () => {
      setLoading(true);
      setErrorMsg(null);
      try {
        const res =
          historyMode === "alerts"
            ? await getAlerts({
                limit,
                offset,
                level: alertLevelFilter === "all" ? undefined : alertLevelFilter,
              })
            : await getFlows({
                limit,
                offset,
                alert_level: flowAlertFilter === "all" ? undefined : flowAlertFilter,
                anonymity_label: anonymityFilter === "all" ? undefined : anonymityFilter,
                behavior_label: behaviorFilter === "all" ? undefined : behaviorFilter,
                protocol: protocolFilter === "all" ? undefined : protocolFilter,
                search: searchText.trim() || undefined,
              });

        if (!active) {
          return;
        }
        setItems(res.items);
        setTotal(res.total);
        setFetchedAlertCount(liveAlertCountRef.current);
      } catch (err) {
        if (!active) {
          return;
        }
        if (err instanceof ApiError) {
          setErrorMsg(err.detail);
        } else {
          setErrorMsg("Unable to load SQLite history. Ensure FastAPI backend is running.");
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    };

    void load();
    return () => {
      active = false;
    };
  }, [
    historyMode,
    alertLevelFilter,
    flowAlertFilter,
    anonymityFilter,
    behaviorFilter,
    protocolFilter,
    searchText,
    limit,
    offset,
    refreshNonce,
  ]);

  const handleManualRefresh = useCallback(() => {
    setRefreshNonce((n) => n + 1);
  }, []);

  const hasNewLiveAlerts = liveAlertCount > fetchedAlertCount;
  const highTotal = stats?.alert_counts?.high ?? 0;
  const suspiciousTotal = stats?.alert_counts?.suspicious ?? 0;
  const pagination = computePaginationMeta(total, limit, offset);

  const switchMode = (mode: HistoryMode) => {
    setHistoryMode(mode);
    setOffset(0);
  };

  return (
    <div className="space-y-4">
      {/* Summary Strip */}
      <div className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">High Severity Alerts</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-rose-300">{highTotal}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">Suspicious / Tunnel Alerts</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-amber-300">
            {suspiciousTotal}
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <p className="text-xs text-slate-400">Matching SQLite Records</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-cyan-300">{total}</p>
        </div>
      </div>

      {/* Stale-stream hint */}
      {hasNewLiveAlerts && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          <span className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            New alerts detected in live stream — Refresh to load latest SQLite rows.
          </span>
          <button
            type="button"
            onClick={handleManualRefresh}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/20 px-2.5 py-1 font-medium text-amber-100 hover:bg-amber-500/30"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      )}

      {/* Switcher & Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => switchMode("alerts")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ring-1 transition-colors ${
              historyMode === "alerts"
                ? "bg-cyan-500/15 text-cyan-300 ring-cyan-500/30"
                : "bg-slate-800/80 text-slate-300 ring-slate-700 hover:bg-slate-800"
            }`}
          >
            <AlertTriangle className="h-3.5 w-3.5" />
            Security Alerts
          </button>

          <button
            type="button"
            onClick={() => switchMode("all_flows")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ring-1 transition-colors ${
              historyMode === "all_flows"
                ? "bg-cyan-500/15 text-cyan-300 ring-cyan-500/30"
                : "bg-slate-800/80 text-slate-300 ring-slate-700 hover:bg-slate-800"
            }`}
          >
            <Database className="h-3.5 w-3.5" />
            All Persisted Flows
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {historyMode === "alerts" ? (
            <select
              aria-label="Filter alerts by level"
              value={alertLevelFilter}
              onChange={(e) => {
                setAlertLevelFilter(e.target.value as "all" | "suspicious" | "high");
                setOffset(0);
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="all">Level: All Alerts</option>
              <option value="high">High Only</option>
              <option value="suspicious">Suspicious Only</option>
            </select>
          ) : (
            <>
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <input
                  type="text"
                  value={searchText}
                  onChange={(e) => {
                    setSearchText(e.target.value);
                    setOffset(0);
                  }}
                  placeholder="Search IP, flow ID..."
                  className="rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <select
                aria-label="Filter flows by alert level"
                value={flowAlertFilter}
                onChange={(e) => {
                  setFlowAlertFilter(e.target.value as "all" | AlertLevel);
                  setOffset(0);
                }}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
              >
                <option value="all">Alert: All</option>
                <option value="normal">Normal</option>
                <option value="suspicious">Suspicious</option>
                <option value="high">High</option>
              </select>

              <select
                aria-label="Filter flows by anonymity"
                value={anonymityFilter}
                onChange={(e) => {
                  setAnonymityFilter(e.target.value);
                  setOffset(0);
                }}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
              >
                <option value="all">Anonymity: All</option>
                <option value="normal">Normal</option>
                <option value="vpn">VPN</option>
                <option value="tor">Tor</option>
              </select>

              <select
                aria-label="Filter flows by behavior"
                value={behaviorFilter}
                onChange={(e) => {
                  setBehaviorFilter(e.target.value);
                  setOffset(0);
                }}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
              >
                <option value="all">Behavior: All</option>
                <option value="audio_streaming">Audio Streaming</option>
                <option value="video_streaming">Video Streaming</option>
                <option value="browsing">Browsing</option>
                <option value="chat">Chat</option>
                <option value="email">Email</option>
                <option value="file_transfer">File Transfer</option>
                <option value="p2p">P2P</option>
                <option value="voip">VoIP</option>
              </select>

              <select
                aria-label="Filter flows by protocol"
                value={protocolFilter}
                onChange={(e) => {
                  setProtocolFilter(e.target.value);
                  setOffset(0);
                }}
                className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
              >
                <option value="all">Proto: All</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
              </select>
            </>
          )}

          <select
            aria-label="Rows per page"
            value={limit}
            onChange={(e) => {
              setLimit(Number(e.target.value));
              setOffset(0);
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
          >
            <option value={25}>25 / page</option>
            <option value={50}>50 / page</option>
            <option value={100}>100 / page</option>
          </select>

          <button
            type="button"
            onClick={handleManualRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Error State */}
      {errorMsg && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200">
          <span>{errorMsg}</span>
          <button
            type="button"
            onClick={handleManualRefresh}
            className="rounded-lg border border-rose-500/40 bg-rose-500/20 px-3 py-1 font-medium hover:bg-rose-500/30"
          >
            Retry
          </button>
        </div>
      )}

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        {loading && items.length === 0 ? (
          <div className="flex h-64 items-center justify-center text-sm text-slate-400">
            Loading persisted records...
          </div>
        ) : items.length === 0 ? (
          <div className="flex h-64 items-center justify-center text-sm text-slate-500">
            No matching records found in SQLite history.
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
                  <th className="px-4 py-3 font-medium">Alert Level</th>
                  <th className="px-4 py-3 font-medium">Reasons</th>
                  <th className="px-4 py-3 text-right font-medium">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((flow) => (
                  <tr
                    key={`${flow.flow_id}-${flow.predicted_at_utc}`}
                    onClick={() => onSelectFlow(flow)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/50"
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
                    <td className="max-w-xs truncate px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {flow.alert_reasons.length > 0
                        ? flow.alert_reasons.map(formatAlertReason).join("; ")
                        : "—"}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-1 text-[11px] text-cyan-300">
                        <Eye className="h-3 w-3" />
                        Details
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 bg-slate-950/50 px-4 py-3 text-xs text-slate-400">
          <span className="font-mono">
            Showing {pagination.startItem}&ndash;{pagination.endItem} of {total} (Page{" "}
            {pagination.currentPage} / {pagination.totalPages})
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!pagination.hasPrev || loading}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:bg-slate-700 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </button>
            <button
              type="button"
              disabled={!pagination.hasNext || loading}
              onClick={() => setOffset(offset + limit)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-slate-200 hover:bg-slate-700 disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
