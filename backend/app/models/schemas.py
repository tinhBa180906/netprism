"""Pydantic v2 request and response schemas for the NetPrism REST API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class CaptureStartRequest(BaseModel):
    """Request body to start packet capture or PCAP/CSV replay."""

    mode: Literal["replay", "live"] | None = None
    source_path: str | None = None
    interface: str | None = None
    active_timeout_seconds: float | None = Field(default=None, gt=0)
    idle_timeout_seconds: float = Field(default=5.0, gt=0)
    replay_delay_seconds: float = Field(default=0.05, ge=0.0, le=10.0)
    replay_loop: bool = False


class CaptureStatusResponse(BaseModel):
    """Current capture engine status and queue telemetry."""

    mode: str
    is_running: bool
    source_path: str | None = None
    interface: str | None = None
    packets_processed: int = 0
    flows_emitted: int = 0
    active_flows: int = 0
    dropped_flows: int = 0
    last_error: str | None = None


class HealthResponse(BaseModel):
    """Service health, database status, model readiness, and capture state."""

    status: str
    database_ok: bool
    models: dict[str, Any]
    capture: CaptureStatusResponse
    websocket_clients: int


class PaginatedFlowsResponse(BaseModel):
    """Paginated list of flow predictions."""

    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int


class DashboardStatsResponse(BaseModel):
    """Aggregate dashboard KPIs and class distributions."""

    total_flows: int
    total_bytes: float
    avg_inference_latency_ms: float
    alert_counts: dict[str, int]
    anonymity_distribution: dict[str, int]
    behavior_distribution: dict[str, int]
    protocol_distribution: dict[str, int]


class ClearFlowsResponse(BaseModel):
    """Response confirming deleted flow count."""

    deleted_count: int


class ModelReloadResponse(BaseModel):
    """Response returning updated model service status after reload."""

    is_ready: bool
    models_dir: str
    schema_version: str
    loaded_models: dict[str, Any]
    missing_models: list[str]
