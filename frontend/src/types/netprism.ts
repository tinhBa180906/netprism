/**
 * Backend-aligned TypeScript contracts for NetPrism ETA.
 * Mirrors backend/app/models/schemas.py and InferenceResult.to_dict().
 */

export type AlertLevel = "normal" | "suspicious" | "high";
export type AnomalySeverity = "normal" | "suspicious" | "high";
export type CaptureMode = "replay" | "live";
export type DashboardView = "overview" | "live_flows" | "alerts" | "controls";
export type WsConnectionState = "connecting" | "connected" | "reconnecting" | "disconnected";

export interface AnonymityPrediction {
  label: string;
  confidence: number;
  probabilities: Record<string, number>;
}

export interface BehaviorPrediction {
  label: string;
  confidence: number;
  probabilities: Record<string, number>;
}

export interface AnomalyPrediction {
  is_anomaly: boolean;
  severity: AnomalySeverity;
  anomaly_score: number;
  risk_score: number;
  threshold_warning: number;
  threshold_alert: number;
}

export interface FlowPrediction {
  flow_id: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  start_time: number;
  end_time: number;
  packet_count: number;
  total_bytes: number;
  features: Record<string, number>;
  anonymity: AnonymityPrediction;
  behavior: BehaviorPrediction;
  anomaly: AnomalyPrediction;
  alert_level: AlertLevel;
  alert_reasons: string[];
  inference_latency_ms: number;
  predicted_at_utc: string;
}

export interface CaptureStatus {
  mode: string;
  is_running: boolean;
  source_path: string | null;
  interface: string | null;
  packets_processed: number;
  flows_emitted: number;
  active_flows: number;
  dropped_flows: number;
  last_error: string | null;
}

export interface LoadedModelMeta {
  algorithm: string | null;
  schema_version: string | null;
  trained_at_utc: string | null;
  metrics: Record<string, number>;
}

export interface ModelStatus {
  is_ready: boolean;
  models_dir: string;
  schema_version: string;
  loaded_models: Record<string, LoadedModelMeta>;
  missing_models: string[];
}

export interface HealthResponse {
  status: string;
  database_ok: boolean;
  models: ModelStatus;
  capture: CaptureStatus;
  websocket_clients: number;
}

export interface DashboardStats {
  total_flows: number;
  total_bytes: number;
  avg_inference_latency_ms: number;
  alert_counts: Record<string, number>;
  anonymity_distribution: Record<string, number>;
  behavior_distribution: Record<string, number>;
  protocol_distribution: Record<string, number>;
}

export interface PaginatedFlowsResponse {
  items: FlowPrediction[];
  total: number;
  limit: number;
  offset: number;
}

export interface ClearFlowsResponse {
  deleted_count: number;
}

export interface CaptureStartRequest {
  mode?: CaptureMode | null;
  source_path?: string | null;
  interface?: string | null;
  active_timeout_seconds?: number | null;
  idle_timeout_seconds?: number;
  replay_delay_seconds?: number;
  replay_loop?: boolean;
}

export type WsMessage =
  | { type: "status"; data: CaptureStatus }
  | { type: "flow_prediction"; data: FlowPrediction }
  | { type: "pong" };
