"""Thread-to-asyncio runtime orchestrator bridging CaptureEngine, Inference, DB, and WS."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from pathlib import Path
from typing import Any

from backend.app.api.ws_manager import ConnectionManager
from backend.app.core.config import PROJECT_ROOT, Settings
from backend.app.core.database import (
    DatabaseManager,
    clear_flows,
    compute_dashboard_stats,
    query_alerts,
    query_flows,
    save_inference_result,
)
from backend.app.inference.predictor import InferenceResult, MultiModelInferenceService
from backend.app.models.schemas import CaptureStartRequest
from backend.app.sniffer.capture_engine import SUPPORTED_REPLAY_EXTENSIONS, CaptureEngine
from backend.app.sniffer.flow_aggregator import FlowRecord

logger = logging.getLogger("netprism.backend.runtime")


class ModelsNotReadyError(RuntimeError):
    """Raised when capture/inference is requested before all 3 models are loaded."""


class CaptureConflictError(RuntimeError):
    """Raised when an operation conflicts with an active capture session."""


class InvalidCaptureConfigError(ValueError):
    """Raised when capture/replay configuration is invalid."""


class NetPrismRuntime:
    """Coordinates database, inference service, capture engine, and WebSocket hub."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db = DatabaseManager(settings.SQLITE_DB_PATH)
        self.inference_service = MultiModelInferenceService(
            settings.MODEL_ARTIFACT_DIR,
            auto_load=True,
        )
        self.ws_manager = ConnectionManager()
        self.capture_engine: CaptureEngine | None = None

        self._loop: asyncio.AbstractEventLoop | None = None
        self._flow_queue: asyncio.Queue[FlowRecord] | None = None
        self._consumer_task: asyncio.Task[None] | None = None
        self._dropped_flows: int = 0

    async def startup(self) -> None:
        """Initialize SQLite schema and start the asyncio flow consumer task."""
        self.db.init_db()
        self._loop = asyncio.get_running_loop()
        self._flow_queue = asyncio.Queue(maxsize=500)
        self._consumer_task = asyncio.create_task(
            self._consumer_loop(),
            name="netprism-flow-consumer",
        )
        logger.info("NetPrismRuntime started (db=%s).", self.settings.SQLITE_DB_PATH)

    async def shutdown(self) -> None:
        """Stop capture engine, drain/cancel consumer task, and dispose SQLite pool."""
        if self.capture_engine is not None and self.capture_engine.is_running:
            await asyncio.to_thread(self.capture_engine.stop, 5.0)

        if self._consumer_task is not None:
            self._consumer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._consumer_task
            self._consumer_task = None

        self.db.dispose()
        logger.info("NetPrismRuntime shut down cleanly.")

    def on_flow_from_thread(self, flow: FlowRecord) -> None:
        """Thread-safe callback invoked by CaptureEngine to enqueue a FlowRecord."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(self._enqueue_flow_nowait, flow)

    def _enqueue_flow_nowait(self, flow: FlowRecord) -> None:
        if self._flow_queue is None:
            return
        try:
            self._flow_queue.put_nowait(flow)
        except asyncio.QueueFull:
            self._dropped_flows += 1
            if self._dropped_flows == 1 or self._dropped_flows % 50 == 0:
                logger.warning(
                    "Flow queue full (maxsize=500); dropped %d flow(s).",
                    self._dropped_flows,
                )

    def _process_and_persist_flow(self, flow: FlowRecord) -> InferenceResult:
        result = self.inference_service.predict_flow(flow)
        with self.db.session_scope() as session:
            save_inference_result(session, result)
        return result

    async def _consumer_loop(self) -> None:
        assert self._flow_queue is not None
        while True:
            flow = await self._flow_queue.get()
            try:
                if not self.inference_service.is_ready:
                    continue
                result = await asyncio.to_thread(self._process_and_persist_flow, flow)
                await self.ws_manager.broadcast_json(
                    {
                        "type": "flow_prediction",
                        "data": result.to_dict(),
                    }
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.exception("Error processing flow %s: %s", flow.flow_id, exc)
            finally:
                self._flow_queue.task_done()

    def get_capture_status(self) -> dict[str, Any]:
        """Return capture engine status snapshot with dropped-flow telemetry."""
        if self.capture_engine is None:
            return {
                "mode": self.settings.CAPTURE_MODE,
                "is_running": False,
                "source_path": (
                    str(self.settings.REPLAY_PCAP_PATH)
                    if self.settings.CAPTURE_MODE == "replay"
                    else None
                ),
                "interface": self.settings.LIVE_CAPTURE_INTERFACE or None,
                "packets_processed": 0,
                "flows_emitted": 0,
                "active_flows": 0,
                "dropped_flows": self._dropped_flows,
                "last_error": None,
            }
        status = self.capture_engine.get_status()
        status["dropped_flows"] = self._dropped_flows
        return status

    def _resolve_replay_path(self, raw_path: str | None) -> Path:
        candidate = Path(raw_path) if raw_path else self.settings.REPLAY_PCAP_PATH
        if not candidate.is_absolute() and not candidate.is_file():
            candidate = (PROJECT_ROOT / candidate).resolve()
        if not candidate.is_file():
            raise InvalidCaptureConfigError(f"Replay source file not found: {candidate}")
        if candidate.suffix.lower() not in SUPPORTED_REPLAY_EXTENSIONS:
            raise InvalidCaptureConfigError(
                f"Unsupported replay file extension '{candidate.suffix}'. "
                f"Expected one of {sorted(SUPPORTED_REPLAY_EXTENSIONS)}."
            )
        return candidate

    async def start_capture(self, req: CaptureStartRequest) -> dict[str, Any]:
        """Validate readiness/config and start CaptureEngine."""
        if not self.inference_service.is_ready:
            raise ModelsNotReadyError(
                "Cannot start capture: inference models are not loaded. "
                f"Missing: {self.inference_service.get_status()['missing_models']}"
            )
        if self.capture_engine is not None and self.capture_engine.is_running:
            raise CaptureConflictError("Capture session is already running.")

        mode = req.mode or self.settings.CAPTURE_MODE
        source_path: Path | None = None
        if mode == "replay":
            source_path = self._resolve_replay_path(req.source_path)

        interface = (
            req.interface
            if req.interface is not None
            else (self.settings.LIVE_CAPTURE_INTERFACE or None)
        )
        active_timeout = (
            req.active_timeout_seconds
            if req.active_timeout_seconds is not None
            else float(self.settings.DEFAULT_FLOW_WINDOW_SECONDS)
        )

        self._dropped_flows = 0
        self.capture_engine = CaptureEngine(
            on_flow=self.on_flow_from_thread,
            mode=mode,
            source_path=source_path,
            interface=interface,
            active_timeout_seconds=active_timeout,
            idle_timeout_seconds=req.idle_timeout_seconds,
            replay_delay_seconds=req.replay_delay_seconds,
            replay_loop=req.replay_loop,
        )
        self.capture_engine.start()

        status = self.get_capture_status()
        await self.ws_manager.broadcast_json({"type": "status", "data": status})
        return status

    async def stop_capture(self) -> dict[str, Any]:
        """Stop active CaptureEngine cleanly, drain pending flows briefly, and broadcast."""
        if self.capture_engine is not None and self.capture_engine.is_running:
            await asyncio.to_thread(self.capture_engine.stop, 5.0)

        if self._flow_queue is not None and not self._flow_queue.empty():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._flow_queue.join(), timeout=2.0)

        status = self.get_capture_status()
        await self.ws_manager.broadcast_json({"type": "status", "data": status})
        return status

    def reload_models(self) -> dict[str, Any]:
        """Reload model bundles from disk when capture is idle."""
        if self.capture_engine is not None and self.capture_engine.is_running:
            raise CaptureConflictError("Cannot reload models while capture is running.")
        return self.inference_service.load_models(strict=False)

    def get_health(self) -> dict[str, Any]:
        """Return overall service health snapshot."""
        db_ok = self.db.ping()
        return {
            "status": "ok" if db_ok else "degraded",
            "database_ok": db_ok,
            "models": self.inference_service.get_status(),
            "capture": self.get_capture_status(),
            "websocket_clients": self.ws_manager.active_count,
        }

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate dashboard KPIs from SQLite."""
        with self.db.session_scope() as session:
            return compute_dashboard_stats(session)

    def get_flows(
        self,
        limit: int = 50,
        offset: int = 0,
        alert_level: str | None = None,
        anonymity_label: str | None = None,
        behavior_label: str | None = None,
        protocol: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Return paginated flow predictions."""
        with self.db.session_scope() as session:
            items, total = query_flows(
                session,
                limit=limit,
                offset=offset,
                alert_level=alert_level,
                anonymity_label=anonymity_label,
                behavior_label=behavior_label,
                protocol=protocol,
                search=search,
            )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def get_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
        level: str | None = None,
    ) -> dict[str, Any]:
        """Return paginated alert predictions."""
        with self.db.session_scope() as session:
            items, total = query_alerts(session, limit=limit, offset=offset, level=level)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def clear_all_flows(self) -> int:
        """Delete all persisted flow predictions."""
        with self.db.session_scope() as session:
            return clear_flows(session)
