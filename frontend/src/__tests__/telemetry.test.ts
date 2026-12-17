import { describe, expect, it } from "vitest";
import type { DashboardStats, FlowPrediction } from "../types/netprism";
import {
  buildThroughputSeries,
  CANONICAL_FEATURE_META,
  filterLiveFlows,
  formatAlertReason,
  formatBehaviorLabel,
  formatBytes,
  formatDurationUs,
  mergeStatsWithLiveFlow,
} from "../utils/telemetry";

function makeFlow(overrides: Partial<FlowPrediction> = {}): FlowPrediction {
  return {
    flow_id: "TCP-10.0.0.1:5000-10.0.0.2:443-1",
    src_ip: "10.0.0.1",
    dst_ip: "10.0.0.2",
    src_port: 5000,
    dst_port: 443,
    protocol: "TCP",
    start_time: 1000,
    end_time: 1001,
    packet_count: 4,
    total_bytes: 1024,
    features: { flow_duration: 1_000_000 },
    anonymity: { label: "normal", confidence: 0.95, probabilities: { normal: 0.95 } },
    behavior: { label: "video_streaming", confidence: 0.9, probabilities: { video_streaming: 0.9 } },
    anomaly: {
      is_anomaly: false,
      severity: "normal",
      anomaly_score: -0.1,
      risk_score: 0.2,
      threshold_warning: 0.0,
      threshold_alert: 0.2,
    },
    alert_level: "normal",
    alert_reasons: [],
    inference_latency_ms: 4.0,
    predicted_at_utc: "2026-12-17T08:00:00Z",
    ...overrides,
  };
}

describe("telemetry utilities", () => {
  it("formats bytes, microsecond durations, behavior labels, and alert reasons", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.50 KB");
    expect(formatBytes(2 * 1024 * 1024)).toBe("2.00 MB");

    expect(formatDurationUs(450)).toBe("450 µs");
    expect(formatDurationUs(12_400)).toBe("12.4 ms");
    expect(formatDurationUs(4_250_000)).toBe("4.25 s");

    expect(formatBehaviorLabel("video_streaming")).toBe("Video Streaming");
    expect(formatBehaviorLabel("voip")).toBe("VoIP");
    expect(formatBehaviorLabel("p2p")).toBe("P2P");

    expect(formatAlertReason("tor_tunnel_detected")).toContain("Tor");
    expect(formatAlertReason("high_anomaly_score")).toContain("High Anomaly");
  });

  it("merges incoming flows into DashboardStats immutably with exact running average", () => {
    const flow1 = makeFlow({ total_bytes: 500, inference_latency_ms: 2.0 });
    const stats1 = mergeStatsWithLiveFlow(null, flow1);
    expect(stats1.total_flows).toBe(1);
    expect(stats1.total_bytes).toBe(500);
    expect(stats1.avg_inference_latency_ms).toBeCloseTo(2.0);
    expect(stats1.alert_counts.normal).toBe(1);
    expect(stats1.anonymity_distribution.normal).toBe(1);
    expect(stats1.behavior_distribution.video_streaming).toBe(1);
    expect(stats1.protocol_distribution.TCP).toBe(1);

    const existing: DashboardStats = {
      ...stats1,
      alert_counts: { ...stats1.alert_counts },
      anonymity_distribution: { ...stats1.anonymity_distribution },
      behavior_distribution: { ...stats1.behavior_distribution },
      protocol_distribution: { ...stats1.protocol_distribution },
    };

    const flow2 = makeFlow({
      flow_id: "UDP-1",
      protocol: "UDP",
      total_bytes: 1500,
      inference_latency_ms: 6.0,
      alert_level: "high",
      anonymity: { label: "tor", confidence: 0.9, probabilities: { tor: 0.9 } },
    });

    const stats2 = mergeStatsWithLiveFlow(existing, flow2);
    // Original object must remain untouched
    expect(existing.total_flows).toBe(1);
    expect(stats2.total_flows).toBe(2);
    expect(stats2.total_bytes).toBe(2000);
    expect(stats2.avg_inference_latency_ms).toBeCloseTo(4.0);
    expect(stats2.alert_counts.high).toBe(1);
    expect(stats2.anonymity_distribution.tor).toBe(1);
    expect(stats2.protocol_distribution.UDP).toBe(1);
  });

  it("builds chronological throughput series and respects maxBuckets", () => {
    expect(buildThroughputSeries([])).toEqual([]);

    const flows = [
      makeFlow({ flow_id: "f3", predicted_at_utc: "2026-12-17T08:00:05Z", alert_level: "high" }),
      makeFlow({ flow_id: "f1", predicted_at_utc: "2026-12-17T08:00:01Z", alert_level: "normal" }),
      makeFlow({
        flow_id: "f2",
        predicted_at_utc: "2026-12-17T08:00:01Z",
        alert_level: "suspicious",
      }),
      makeFlow({ flow_id: "f4", predicted_at_utc: "2026-12-17T08:00:10Z", alert_level: "normal" }),
    ];

    const series = buildThroughputSeries(flows, 2);
    expect(series).toHaveLength(2);
    expect(series[0].timeLabel).toBe("08:00:05");
    expect(series[0].high).toBe(1);
    expect(series[1].timeLabel).toBe("08:00:10");

    const fullSeries = buildThroughputSeries(flows, 10);
    expect(fullSeries).toHaveLength(3);
    expect(fullSeries[0].timeLabel).toBe("08:00:01");
    expect(fullSeries[0].normal).toBe(1);
    expect(fullSeries[0].suspicious).toBe(1);
    expect(fullSeries[0].totalFlows).toBe(2);
  });

  it("filters live flows by search, alert level, anonymity, and protocol", () => {
    const flows = [
      makeFlow({
        flow_id: "a",
        src_ip: "10.0.0.1",
        dst_port: 443,
        protocol: "TCP",
        alert_level: "normal",
        anonymity: { label: "normal", confidence: 0.9, probabilities: {} },
      }),
      makeFlow({
        flow_id: "b",
        src_ip: "192.168.1.50",
        dst_port: 9001,
        protocol: "TCP",
        alert_level: "high",
        anonymity: { label: "tor", confidence: 0.9, probabilities: {} },
      }),
      makeFlow({
        flow_id: "c",
        src_ip: "10.0.0.8",
        dst_port: 53,
        protocol: "UDP",
        alert_level: "suspicious",
        anonymity: { label: "vpn", confidence: 0.8, probabilities: {} },
      }),
    ];

    expect(
      filterLiveFlows(flows, {
        search: "9001",
        alertLevel: "high",
        anonymity: "tor",
        protocol: "TCP",
      }),
    ).toHaveLength(1);

    expect(
      filterLiveFlows(flows, {
        search: "",
        alertLevel: "all",
        anonymity: "all",
        protocol: "UDP",
      }).map((f) => f.flow_id),
    ).toEqual(["c"]);
  });

  it("defines all 18 canonical features in CANONICAL_FEATURE_META", () => {
    expect(CANONICAL_FEATURE_META).toHaveLength(18);
    expect(CANONICAL_FEATURE_META[0].key).toBe("flow_duration");
    expect(CANONICAL_FEATURE_META[17].key).toBe("down_up_ratio");
  });
});
