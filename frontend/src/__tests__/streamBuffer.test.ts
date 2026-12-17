import { describe, expect, it } from "vitest";
import type { FlowPrediction } from "../types/netprism";
import {
  calculateBackoffDelayMs,
  mergeLiveFlowBuffer,
  resolveWebSocketUrl,
} from "../utils/streamBuffer";

function makeFlow(id: string): FlowPrediction {
  return {
    flow_id: id,
    src_ip: "10.0.0.1",
    dst_ip: "10.0.0.2",
    src_port: 5000,
    dst_port: 443,
    protocol: "TCP",
    start_time: 1000,
    end_time: 1001,
    packet_count: 4,
    total_bytes: 512,
    features: { flow_duration: 1_000_000 },
    anonymity: { label: "normal", confidence: 0.95, probabilities: { normal: 0.95 } },
    behavior: { label: "browsing", confidence: 0.9, probabilities: { browsing: 0.9 } },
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
    inference_latency_ms: 1.5,
    predicted_at_utc: "2026-12-17T08:00:00Z",
  };
}

describe("streamBuffer utilities", () => {
  it("prepends newest flow, deduplicates by flow_id, and caps at maxItems (300)", () => {
    let buffer: FlowPrediction[] = [];
    for (let i = 0; i < 305; i += 1) {
      buffer = mergeLiveFlowBuffer(buffer, makeFlow(`flow-${i}`));
    }
    expect(buffer).toHaveLength(300);
    expect(buffer[0].flow_id).toBe("flow-304");
    expect(buffer[299].flow_id).toBe("flow-5");

    // Re-inserting an existing flow_id moves it to front without increasing size
    const deduped = mergeLiveFlowBuffer(buffer, makeFlow("flow-100"));
    expect(deduped).toHaveLength(300);
    expect(deduped[0].flow_id).toBe("flow-100");
    expect(deduped.filter((f) => f.flow_id === "flow-100")).toHaveLength(1);
  });

  it("calculates exponential backoff capped at 15000ms", () => {
    expect(calculateBackoffDelayMs(0)).toBe(1000);
    expect(calculateBackoffDelayMs(1)).toBe(2000);
    expect(calculateBackoffDelayMs(2)).toBe(4000);
    expect(calculateBackoffDelayMs(3)).toBe(8000);
    expect(calculateBackoffDelayMs(4)).toBe(15000);
    expect(calculateBackoffDelayMs(10)).toBe(15000);
  });

  it("resolves WebSocket URL from location protocol or explicit env override", () => {
    expect(
      resolveWebSocketUrl("", { protocol: "http:", host: "localhost:5173" }),
    ).toBe("ws://localhost:5173/ws/flows");

    expect(
      resolveWebSocketUrl(undefined, { protocol: "https:", host: "netprism.local" }),
    ).toBe("wss://netprism.local/ws/flows");

    expect(
      resolveWebSocketUrl("ws://127.0.0.1:8000/ws/flows", {
        protocol: "http:",
        host: "localhost:5173",
      }),
    ).toBe("ws://127.0.0.1:8000/ws/flows");
  });
});
