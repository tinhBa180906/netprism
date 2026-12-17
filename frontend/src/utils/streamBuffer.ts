/**
 * Pure helper utilities for WebSocket URL resolution, exponential backoff,
 * and bounded real-time flow buffer management.
 */

import type { FlowPrediction } from "../types/netprism";

export const DEFAULT_MAX_FLOW_BUFFER = 300;
export const DEFAULT_BACKOFF_BASE_MS = 1000;
export const DEFAULT_BACKOFF_MAX_MS = 15000;

export function resolveWebSocketUrl(
  envUrl?: string,
  locationObj?: Pick<Location, "protocol" | "host">,
): string {
  if (typeof envUrl === "string" && envUrl.trim().length > 0) {
    return envUrl.trim();
  }

  const loc =
    locationObj ??
    (typeof window !== "undefined" ? window.location : { protocol: "http:", host: "127.0.0.1:5173" });

  const wsProtocol = loc.protocol === "https:" ? "wss:" : "ws:";
  return `${wsProtocol}//${loc.host}/ws/flows`;
}

export function calculateBackoffDelayMs(
  attempt: number,
  baseMs: number = DEFAULT_BACKOFF_BASE_MS,
  maxMs: number = DEFAULT_BACKOFF_MAX_MS,
): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  const delay = baseMs * 2 ** safeAttempt;
  return Math.min(delay, maxMs);
}

export function mergeLiveFlowBuffer(
  existing: FlowPrediction[],
  incoming: FlowPrediction,
  maxItems: number = DEFAULT_MAX_FLOW_BUFFER,
): FlowPrediction[] {
  if (maxItems <= 0) {
    return [];
  }
  const filtered = existing.filter((item) => item.flow_id !== incoming.flow_id);
  return [incoming, ...filtered].slice(0, maxItems);
}
