/**
 * Pure telemetry formatting, stats merging, chart bucketing, and filtering helpers.
 */

import type { AlertLevel, DashboardStats, FlowPrediction } from "../types/netprism";

export interface CanonicalFeatureMeta {
  key: string;
  label: string;
  unit: string;
}

export const CANONICAL_FEATURE_META: readonly CanonicalFeatureMeta[] = [
  { key: "flow_duration", label: "Flow Duration", unit: "µs" },
  { key: "total_fwd_packets", label: "Total Fwd Packets", unit: "pkts" },
  { key: "total_bwd_packets", label: "Total Bwd Packets", unit: "pkts" },
  { key: "total_fwd_bytes", label: "Total Fwd Bytes", unit: "bytes" },
  { key: "total_bwd_bytes", label: "Total Bwd Bytes", unit: "bytes" },
  { key: "fwd_pkt_len_max", label: "Fwd Pkt Len Max", unit: "bytes" },
  { key: "fwd_pkt_len_mean", label: "Fwd Pkt Len Mean", unit: "bytes" },
  { key: "bwd_pkt_len_max", label: "Bwd Pkt Len Max", unit: "bytes" },
  { key: "bwd_pkt_len_mean", label: "Bwd Pkt Len Mean", unit: "bytes" },
  { key: "pkt_len_min", label: "Pkt Len Min", unit: "bytes" },
  { key: "pkt_len_max", label: "Pkt Len Max", unit: "bytes" },
  { key: "pkt_len_mean", label: "Pkt Len Mean", unit: "bytes" },
  { key: "pkt_len_std", label: "Pkt Len Std", unit: "bytes" },
  { key: "flow_bytes_per_sec", label: "Flow Bytes/s", unit: "B/s" },
  { key: "flow_packets_per_sec", label: "Flow Packets/s", unit: "pkt/s" },
  { key: "flow_iat_mean", label: "Flow IAT Mean", unit: "µs" },
  { key: "flow_iat_std", label: "Flow IAT Std", unit: "µs" },
  { key: "down_up_ratio", label: "Down/Up Ratio", unit: "ratio" },
] as const;

export interface ThroughputPoint {
  bucketTs: number;
  timeLabel: string;
  normal: number;
  suspicious: number;
  high: number;
  totalFlows: number;
  totalBytes: number;
}

export interface LiveFlowFilters {
  search: string;
  alertLevel: "all" | AlertLevel;
  anonymity: string;
  protocol: string;
}

const BEHAVIOR_SPECIAL_CASES: Record<string, string> = {
  voip: "VoIP",
  p2p: "P2P",
};

const ALERT_REASON_LABELS: Record<string, string> = {
  high_anomaly_score: "High Anomaly Score (Exceeds Alert Threshold)",
  elevated_anomaly_score: "Elevated Anomaly Score (Exceeds Warning Threshold)",
  tor_tunnel_detected: "Tor Anonymity Tunnel Detected",
  vpn_tunnel_detected: "VPN Tunnel Detected",
};

export function formatBytes(bytes: number): string {
  const safe = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  if (safe < 1024) {
    return `${Math.round(safe)} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = safe / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value.toFixed(2)} ${units[unitIdx]}`;
}

export function formatDurationUs(durationUs: number): string {
  const safe = Number.isFinite(durationUs) && durationUs >= 0 ? durationUs : 0;
  if (safe < 1000) {
    return `${Math.round(safe)} µs`;
  }
  if (safe < 1_000_000) {
    return `${(safe / 1000).toFixed(1)} ms`;
  }
  return `${(safe / 1_000_000).toFixed(2)} s`;
}

export function formatLatencyMs(ms: number): string {
  const safe = Number.isFinite(ms) && ms >= 0 ? ms : 0;
  return `${safe.toFixed(1)} ms`;
}

export function formatBehaviorLabel(label: string): string {
  const cleaned = label.trim().toLowerCase();
  if (!cleaned) {
    return "Unknown";
  }
  if (cleaned in BEHAVIOR_SPECIAL_CASES) {
    return BEHAVIOR_SPECIAL_CASES[cleaned];
  }
  return cleaned
    .split(/[_\-\s]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function formatAlertReason(reason: string): string {
  return ALERT_REASON_LABELS[reason] ?? reason.replace(/_/g, " ");
}

export function formatFeatureValue(value: number | undefined): string {
  if (value === undefined || !Number.isFinite(value)) {
    return "0";
  }
  if (Math.abs(value) >= 1000 || Number.isInteger(value)) {
    return value.toLocaleString(undefined, { maximumFractionDigits: 2 });
  }
  return value.toFixed(3);
}

export function mergeStatsWithLiveFlow(
  current: DashboardStats | null,
  incoming: FlowPrediction,
): DashboardStats {
  const prevTotalFlows = current?.total_flows ?? 0;
  const prevTotalBytes = current?.total_bytes ?? 0;
  const prevAvgLatency = current?.avg_inference_latency_ms ?? 0;

  const nextTotalFlows = prevTotalFlows + 1;
  const safeIncomingBytes = Number.isFinite(incoming.total_bytes) ? incoming.total_bytes : 0;
  const safeIncomingLatency = Number.isFinite(incoming.inference_latency_ms)
    ? incoming.inference_latency_ms
    : 0;

  const nextAvgLatency =
    (prevAvgLatency * prevTotalFlows + safeIncomingLatency) / nextTotalFlows;

  const alertCounts: Record<string, number> = {
    normal: 0,
    suspicious: 0,
    high: 0,
    ...(current?.alert_counts ?? {}),
  };
  alertCounts[incoming.alert_level] = (alertCounts[incoming.alert_level] ?? 0) + 1;

  const anonymityDist: Record<string, number> = { ...(current?.anonymity_distribution ?? {}) };
  const anonKey = incoming.anonymity.label;
  anonymityDist[anonKey] = (anonymityDist[anonKey] ?? 0) + 1;

  const behaviorDist: Record<string, number> = { ...(current?.behavior_distribution ?? {}) };
  const behavKey = incoming.behavior.label;
  behaviorDist[behavKey] = (behaviorDist[behavKey] ?? 0) + 1;

  const protocolDist: Record<string, number> = { ...(current?.protocol_distribution ?? {}) };
  const protoKey = incoming.protocol;
  protocolDist[protoKey] = (protocolDist[protoKey] ?? 0) + 1;

  return {
    total_flows: nextTotalFlows,
    total_bytes: prevTotalBytes + safeIncomingBytes,
    avg_inference_latency_ms: nextAvgLatency,
    alert_counts: alertCounts,
    anonymity_distribution: anonymityDist,
    behavior_distribution: behaviorDist,
    protocol_distribution: protocolDist,
  };
}

function getBucketEpochSec(flow: FlowPrediction): number {
  const parsed = Date.parse(flow.predicted_at_utc);
  if (Number.isFinite(parsed)) {
    return Math.floor(parsed / 1000);
  }
  return Math.floor(Number.isFinite(flow.end_time) ? flow.end_time : 0);
}

function formatTimeLabel(epochSec: number): string {
  const date = new Date(epochSec * 1000);
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function buildThroughputSeries(
  flows: FlowPrediction[],
  maxBuckets: number = 30,
): ThroughputPoint[] {
  if (flows.length === 0 || maxBuckets <= 0) {
    return [];
  }

  const buckets = new Map<number, ThroughputPoint>();
  for (const flow of flows) {
    const bucketTs = getBucketEpochSec(flow);
    let point = buckets.get(bucketTs);
    if (!point) {
      point = {
        bucketTs,
        timeLabel: formatTimeLabel(bucketTs),
        normal: 0,
        suspicious: 0,
        high: 0,
        totalFlows: 0,
        totalBytes: 0,
      };
      buckets.set(bucketTs, point);
    }

    if (flow.alert_level === "high") {
      point.high += 1;
    } else if (flow.alert_level === "suspicious") {
      point.suspicious += 1;
    } else {
      point.normal += 1;
    }
    point.totalFlows += 1;
    point.totalBytes += Number.isFinite(flow.total_bytes) ? flow.total_bytes : 0;
  }

  return Array.from(buckets.values())
    .sort((a, b) => a.bucketTs - b.bucketTs)
    .slice(-maxBuckets);
}

export function filterLiveFlows(
  flows: FlowPrediction[],
  filters: LiveFlowFilters,
): FlowPrediction[] {
  const query = filters.search.trim().toLowerCase();

  return flows.filter((flow) => {
    if (filters.alertLevel !== "all" && flow.alert_level !== filters.alertLevel) {
      return false;
    }
    if (
      filters.anonymity !== "all" &&
      flow.anonymity.label.toLowerCase() !== filters.anonymity.toLowerCase()
    ) {
      return false;
    }
    if (
      filters.protocol !== "all" &&
      flow.protocol.toUpperCase() !== filters.protocol.toUpperCase()
    ) {
      return false;
    }
    if (query.length > 0) {
      const haystack = [
        flow.flow_id,
        flow.src_ip,
        flow.dst_ip,
        String(flow.src_port),
        String(flow.dst_port),
        flow.behavior.label,
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });
}
