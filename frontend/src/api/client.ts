/**
 * Typed REST API client for the NetPrism FastAPI backend (/api/v1/*).
 */

import type {
  AlertLevel,
  CaptureStartRequest,
  CaptureStatus,
  ClearFlowsResponse,
  DashboardStats,
  HealthResponse,
  ModelStatus,
  PaginatedFlowsResponse,
} from "../types/netprism";

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(`API Error (${status}): ${detail}`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export interface FlowQueryParams {
  limit?: number;
  offset?: number;
  alert_level?: AlertLevel;
  anonymity_label?: string;
  behavior_label?: string;
  protocol?: string;
  search?: string;
}

export interface AlertQueryParams {
  limit?: number;
  offset?: number;
  level?: "suspicious" | "high";
}

export interface ClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

function getDefaultBaseUrl(): string {
  const envUrl = import.meta.env?.VITE_API_BASE_URL;
  if (typeof envUrl === "string" && envUrl.trim().length > 0) {
    return envUrl.trim().replace(/\/+$/, "");
  }
  return "/api/v1";
}

function buildQueryString(params: Record<string, string | number | undefined>): string {
  const searchParams = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && String(value).trim().length > 0) {
      searchParams.set(key, String(value));
    }
  }
  const qs = searchParams.toString();
  return qs ? `?${qs}` : "";
}

async function requestJson<T>(
  path: string,
  init: RequestInit = {},
  options: ClientOptions = {},
): Promise<T> {
  const baseUrl = (options.baseUrl ?? getDefaultBaseUrl()).replace(/\/+$/, "");
  const fetchFn = options.fetchImpl ?? fetch;

  const response = await fetchFn(`${baseUrl}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init.headers ?? {}),
    },
  });

  if (!response.ok) {
    let detail = response.statusText || "Request failed";
    try {
      const body = (await response.json()) as { detail?: unknown };
      if (typeof body.detail === "string") {
        detail = body.detail;
      } else if (body.detail !== undefined) {
        detail = JSON.stringify(body.detail);
      }
    } catch {
      // Fallback to statusText if response body is not JSON
    }
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

export function getHealth(options?: ClientOptions): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health", { method: "GET" }, options);
}

export function getStats(options?: ClientOptions): Promise<DashboardStats> {
  return requestJson<DashboardStats>("/stats", { method: "GET" }, options);
}

export function getFlows(
  params: FlowQueryParams = {},
  options?: ClientOptions,
): Promise<PaginatedFlowsResponse> {
  const qs = buildQueryString({
    limit: params.limit,
    offset: params.offset,
    alert_level: params.alert_level,
    anonymity_label: params.anonymity_label,
    behavior_label: params.behavior_label,
    protocol: params.protocol,
    search: params.search,
  });
  return requestJson<PaginatedFlowsResponse>(`/flows${qs}`, { method: "GET" }, options);
}

export function getAlerts(
  params: AlertQueryParams = {},
  options?: ClientOptions,
): Promise<PaginatedFlowsResponse> {
  const qs = buildQueryString({
    limit: params.limit,
    offset: params.offset,
    level: params.level,
  });
  return requestJson<PaginatedFlowsResponse>(`/alerts${qs}`, { method: "GET" }, options);
}

export function clearFlows(options?: ClientOptions): Promise<ClearFlowsResponse> {
  return requestJson<ClearFlowsResponse>("/flows", { method: "DELETE" }, options);
}

export function getCaptureStatus(options?: ClientOptions): Promise<CaptureStatus> {
  return requestJson<CaptureStatus>("/capture/status", { method: "GET" }, options);
}

export function startCapture(
  payload: CaptureStartRequest = {},
  options?: ClientOptions,
): Promise<CaptureStatus> {
  return requestJson<CaptureStatus>(
    "/capture/start",
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
    options,
  );
}

export function stopCapture(options?: ClientOptions): Promise<CaptureStatus> {
  return requestJson<CaptureStatus>("/capture/stop", { method: "POST" }, options);
}

export function reloadModels(options?: ClientOptions): Promise<ModelStatus> {
  return requestJson<ModelStatus>("/models/reload", { method: "POST" }, options);
}
