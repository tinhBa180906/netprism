"""FastAPI REST endpoints (/api/v1/*) and WebSocket stream (/ws/flows)."""

from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request, WebSocket, WebSocketDisconnect

from backend.app.core.runtime import (
    CaptureConflictError,
    InvalidCaptureConfigError,
    ModelsNotReadyError,
    NetPrismRuntime,
)
from backend.app.models.schemas import (
    CaptureStartRequest,
    CaptureStatusResponse,
    ClearFlowsResponse,
    DashboardStatsResponse,
    HealthResponse,
    ModelReloadResponse,
    PaginatedFlowsResponse,
)

logger = logging.getLogger("netprism.backend.api.routes")

api_router = APIRouter(prefix="/api/v1", tags=["netprism"])
ws_router = APIRouter(tags=["websocket"])


def _get_runtime(request: Request) -> NetPrismRuntime:
    return request.app.state.runtime  # type: ignore[no-any-return]


@api_router.get("/health", response_model=HealthResponse)
def health_check(request: Request) -> dict[str, object]:
    """Return service health, DB connectivity, model readiness, and capture state."""
    return _get_runtime(request).get_health()


@api_router.get("/stats", response_model=DashboardStatsResponse)
def dashboard_stats(request: Request) -> dict[str, object]:
    """Return aggregate KPIs and label distributions from SQLite."""
    return _get_runtime(request).get_stats()


@api_router.get("/flows", response_model=PaginatedFlowsResponse)
def list_flows(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    alert_level: str | None = Query(default=None),
    anonymity_label: str | None = Query(default=None),
    behavior_label: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> dict[str, object]:
    """Return paginated flow predictions newest-first with optional filters."""
    return _get_runtime(request).get_flows(
        limit=limit,
        offset=offset,
        alert_level=alert_level,
        anonymity_label=anonymity_label,
        behavior_label=behavior_label,
        protocol=protocol,
        search=search,
    )


@api_router.get("/alerts", response_model=PaginatedFlowsResponse)
def list_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    level: Literal["suspicious", "high"] | None = Query(default=None),
) -> dict[str, object]:
    """Return paginated suspicious and high-severity alerts."""
    return _get_runtime(request).get_alerts(limit=limit, offset=offset, level=level)


@api_router.delete("/flows", response_model=ClearFlowsResponse)
def delete_flows(request: Request) -> dict[str, int]:
    """Clear all persisted flow predictions from SQLite."""
    deleted = _get_runtime(request).clear_all_flows()
    return {"deleted_count": deleted}


@api_router.get("/capture/status", response_model=CaptureStatusResponse)
def capture_status(request: Request) -> dict[str, object]:
    """Return current capture engine status."""
    return _get_runtime(request).get_capture_status()


@api_router.post("/capture/start", response_model=CaptureStatusResponse)
async def capture_start(
    request: Request,
    payload: CaptureStartRequest | None = None,
) -> dict[str, object]:
    """Start packet capture or PCAP/CSV replay."""
    runtime = _get_runtime(request)
    req = payload or CaptureStartRequest()
    try:
        return await runtime.start_capture(req)
    except ModelsNotReadyError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except CaptureConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except InvalidCaptureConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@api_router.post("/capture/stop", response_model=CaptureStatusResponse)
async def capture_stop(request: Request) -> dict[str, object]:
    """Stop active capture or replay session."""
    return await _get_runtime(request).stop_capture()


@api_router.post("/models/reload", response_model=ModelReloadResponse)
def models_reload(request: Request) -> dict[str, object]:
    """Reload model bundles from disk when capture is idle."""
    runtime = _get_runtime(request)
    try:
        return runtime.reload_models()
    except CaptureConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@ws_router.websocket("/ws/flows")
async def websocket_flows(websocket: WebSocket) -> None:
    """WebSocket stream emitting real-time capture status and flow predictions."""
    runtime: NetPrismRuntime = websocket.app.state.runtime
    await runtime.ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "status", "data": runtime.get_capture_status()})
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.debug("WebSocket closed with error: %s", exc)
    finally:
        runtime.ws_manager.disconnect(websocket)
