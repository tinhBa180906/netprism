import { Activity, AlertTriangle, ArrowRight, Gauge, HardDrive } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { DashboardStats, FlowPrediction } from "../types/netprism";
import {
  buildThroughputSeries,
  formatBehaviorLabel,
  formatBytes,
  formatLatencyMs,
} from "../utils/telemetry";
import { AlertLevelBadge, AnonymityBadge, ProtocolBadge } from "./StatusBadges";

interface OverviewViewProps {
  stats: DashboardStats | null;
  liveFlows: FlowPrediction[];
  onSelectFlow: (flow: FlowPrediction) => void;
  onNavigateLiveFlows: () => void;
}

const ANONYMITY_COLORS: Record<string, string> = {
  normal: "#06b6d4",
  vpn: "#f59e0b",
  tor: "#f43f5e",
};

const TOOLTIP_STYLE = {
  backgroundColor: "#0f172a",
  borderColor: "#334155",
  borderRadius: "0.5rem",
  color: "#f1f5f9",
  fontSize: "12px",
};

export function OverviewView({
  stats,
  liveFlows,
  onSelectFlow,
  onNavigateLiveFlows,
}: OverviewViewProps) {
  const totalFlows = stats?.total_flows ?? 0;
  const totalBytes = stats?.total_bytes ?? 0;
  const avgLatency = stats?.avg_inference_latency_ms ?? 0;
  const highCount = stats?.alert_counts?.high ?? 0;
  const suspiciousCount = stats?.alert_counts?.suspicious ?? 0;
  const alertTotal = highCount + suspiciousCount;

  const tcpCount = stats?.protocol_distribution?.TCP ?? 0;
  const udpCount = stats?.protocol_distribution?.UDP ?? 0;

  const throughputData = buildThroughputSeries(liveFlows, 30);

  const anonymityData = Object.entries(stats?.anonymity_distribution ?? {})
    .filter(([, count]) => count > 0)
    .map(([key, count]) => ({
      name: key === "vpn" ? "VPN" : key === "tor" ? "Tor" : "Normal",
      key,
      value: count,
    }));

  const behaviorData = Object.entries(stats?.behavior_distribution ?? {})
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([key, count]) => ({
      name: formatBehaviorLabel(key),
      count,
    }));

  const recentFlows = liveFlows.slice(0, 6);

  return (
    <div className="space-y-6">
      {/* Row 1: 4 KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Flows</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-100">
            {totalFlows.toLocaleString()}
          </p>
          <p className="mt-1 font-mono text-xs text-slate-400">
            {liveFlows.length} in live buffer
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Traffic Volume</span>
            <HardDrive className="h-4 w-4 text-indigo-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-100">
            {formatBytes(totalBytes)}
          </p>
          <p className="mt-1 font-mono text-xs text-slate-400">
            TCP {tcpCount} / UDP {udpCount}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Threat &amp; Tunnel Alerts</span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-amber-300">
            {alertTotal.toLocaleString()}
          </p>
          <div className="mt-1 flex items-center gap-2">
            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-xs text-rose-300">
              High: {highCount}
            </span>
            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-xs text-amber-300">
              Suspicious: {suspiciousCount}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Avg AI Latency</span>
            <Gauge className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-100">
            {formatLatencyMs(avgLatency)}
          </p>
          <span
            className={`mt-1 inline-block rounded px-1.5 py-0.5 font-mono text-xs ${
              avgLatency <= 50
                ? "bg-emerald-500/15 text-emerald-300"
                : "bg-amber-500/15 text-amber-300"
            }`}
          >
            {avgLatency <= 50 ? "< 50ms SLA" : "> 50ms SLA"}
          </span>
        </div>
      </div>

      {/* Row 2: Throughput Timeline + Anonymity Donut */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-200">
            Live Flow Throughput &amp; Alert Timeline
          </h3>
          <p className="text-xs text-slate-400">
            1-second buckets across latest {liveFlows.length} buffered flows
          </p>

          <div className="mt-4 h-64">
            {throughputData.length === 0 ? (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
                Waiting for live or replay flows...
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={throughputData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeLabel" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area
                    type="monotone"
                    dataKey="normal"
                    stackId="1"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.25}
                    name="Normal"
                  />
                  <Area
                    type="monotone"
                    dataKey="suspicious"
                    stackId="1"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.35}
                    name="Suspicious"
                  />
                  <Area
                    type="monotone"
                    dataKey="high"
                    stackId="1"
                    stroke="#f43f5e"
                    fill="#f43f5e"
                    fillOpacity={0.45}
                    name="High"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-slate-200">
            Anonymity / Tunnel Breakdown
          </h3>
          <p className="text-xs text-slate-400">Model 1 traffic distribution</p>

          <div className="mt-4 h-52">
            {anonymityData.length === 0 ? (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
                No tunnel telemetry yet
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={anonymityData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={76}
                    paddingAngle={3}
                  >
                    {anonymityData.map((entry) => (
                      <Cell
                        key={entry.key}
                        fill={ANONYMITY_COLORS[entry.key] ?? "#64748b"}
                      />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>

          {anonymityData.length > 0 && (
            <div className="mt-2 flex flex-wrap justify-center gap-3 text-xs">
              {anonymityData.map((entry) => {
                const pct =
                  totalFlows > 0 ? Math.round((entry.value / totalFlows) * 100) : 0;
                return (
                  <span key={entry.key} className="flex items-center gap-1.5 text-slate-300">
                    <span
                      className="h-2.5 w-2.5 rounded-full"
                      style={{
                        backgroundColor: ANONYMITY_COLORS[entry.key] ?? "#64748b",
                      }}
                    />
                    {entry.name}: {pct}%
                  </span>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Row 3: Behavior Breakdown + Recent Activity */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-slate-200">
            Application Behavior Classification
          </h3>
          <p className="text-xs text-slate-400">Model 2 encrypted behavior breakdown</p>

          <div className="mt-4 h-64">
            {behaviorData.length === 0 ? (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
                No behavior telemetry yet
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={behaviorData} layout="vertical" margin={{ left: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    stroke="#94a3b8"
                    fontSize={11}
                    width={110}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" fill="#06b6d4" radius={[0, 4, 4, 0]} name="Flows" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-200">Recent Live Flows</h3>
              <p className="text-xs text-slate-400">Click any flow to inspect features</p>
            </div>
            <button
              type="button"
              onClick={onNavigateLiveFlows}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 space-y-2">
            {recentFlows.length === 0 ? (
              <div className="flex h-52 items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
                No flows captured yet
              </div>
            ) : (
              recentFlows.map((flow) => (
                <button
                  key={flow.flow_id}
                  type="button"
                  onClick={() => onSelectFlow(flow)}
                  className="flex w-full items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5 text-left transition-colors hover:border-cyan-500/40 hover:bg-slate-900"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-xs text-slate-200">
                      {flow.src_ip}:{flow.src_port} &rarr; {flow.dst_ip}:{flow.dst_port}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-400">
                      {formatBehaviorLabel(flow.behavior.label)}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <ProtocolBadge protocol={flow.protocol} />
                    <AnonymityBadge label={flow.anonymity.label} />
                    <AlertLevelBadge level={flow.alert_level} />
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
