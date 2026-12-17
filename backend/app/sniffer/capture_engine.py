"""Thread-safe packet capture and PCAP/CSV replay engine."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import numpy as np
import pandas as pd
from scapy.all import sniff
from scapy.utils import PcapReader

from ai_core.schemas.loader import get_feature_names
from backend.app.sniffer.flow_aggregator import FlowAggregator, FlowRecord
from backend.app.sniffer.packet_parser import parse_scapy_packet

logger = logging.getLogger("netprism.backend.sniffer.capture_engine")

SUPPORTED_REPLAY_EXTENSIONS: frozenset[str] = frozenset({".pcap", ".pcapng", ".csv"})


class CaptureEngine:
    """Background capture runner supporting Replay (.pcap/.csv) and Live (Npcap) modes."""

    def __init__(
        self,
        on_flow: Callable[[FlowRecord], None],
        mode: Literal["replay", "live"] = "replay",
        source_path: Path | str | None = None,
        interface: str | None = None,
        active_timeout_seconds: float = 15.0,
        idle_timeout_seconds: float = 5.0,
        min_packets: int = 2,
        max_active_flows: int = 10_000,
        replay_delay_seconds: float = 0.0,
        replay_loop: bool = False,
    ) -> None:
        if mode not in ("replay", "live"):
            raise ValueError(f"Unsupported capture mode '{mode}'. Expected 'replay' or 'live'.")

        self.on_flow = on_flow
        self.mode: Literal["replay", "live"] = mode
        self.source_path: Path | None = Path(source_path) if source_path is not None else None
        self.interface = interface
        self.active_timeout_seconds = active_timeout_seconds
        self.idle_timeout_seconds = idle_timeout_seconds
        self.min_packets = min_packets
        self.max_active_flows = max_active_flows
        self.replay_delay_seconds = max(0.0, float(replay_delay_seconds))
        self.replay_loop = bool(replay_loop)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._packets_processed = 0
        self._flows_emitted = 0
        self._active_flows = 0
        self._last_error: str | None = None

    @property
    def is_running(self) -> bool:
        """Return True if the background capture thread is alive."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def get_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of capture engine telemetry."""
        with self._lock:
            running = self._thread is not None and self._thread.is_alive()
            return {
                "mode": self.mode,
                "is_running": running,
                "source_path": str(self.source_path) if self.source_path else None,
                "interface": self.interface,
                "packets_processed": self._packets_processed,
                "flows_emitted": self._flows_emitted,
                "active_flows": self._active_flows,
                "last_error": self._last_error,
            }

    def start(self) -> None:
        """Validate configuration and start background capture/replay thread."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("CaptureEngine is already running.")

            if self.mode == "replay":
                if self.source_path is None or not self.source_path.is_file():
                    err = f"Replay source file not found: {self.source_path}"
                    self._last_error = err
                    raise FileNotFoundError(err)
                ext = self.source_path.suffix.lower()
                if ext not in SUPPORTED_REPLAY_EXTENSIONS:
                    err = (
                        f"Unsupported replay file extension '{ext}'. "
                        f"Expected one of {sorted(SUPPORTED_REPLAY_EXTENSIONS)}."
                    )
                    self._last_error = err
                    raise ValueError(err)

            self._stop_event.clear()
            self._last_error = None
            self._packets_processed = 0
            self._flows_emitted = 0
            self._active_flows = 0

            self._thread = threading.Thread(
                target=self._run_loop,
                name="netprism-capture",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the background thread to stop and wait up to timeout seconds."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    def _emit_flow(self, flow: FlowRecord) -> None:
        with self._lock:
            self._flows_emitted += 1
        try:
            self.on_flow(flow)
        except Exception as exc:
            logger.exception("on_flow callback error for flow %s: %s", flow.flow_id, exc)

    def _make_aggregator(self) -> FlowAggregator:
        return FlowAggregator(
            active_timeout_seconds=self.active_timeout_seconds,
            idle_timeout_seconds=self.idle_timeout_seconds,
            min_packets=self.min_packets,
            max_active_flows=self.max_active_flows,
        )

    def _run_loop(self) -> None:
        try:
            if self.mode == "replay":
                assert self.source_path is not None
                ext = self.source_path.suffix.lower()
                while not self._stop_event.is_set():
                    if ext in {".pcap", ".pcapng"}:
                        self._run_pcap_replay(self.source_path)
                    else:
                        self._run_csv_replay(self.source_path)

                    if not self.replay_loop:
                        break
            else:
                self._run_live_capture()
        except Exception as exc:
            logger.exception("CaptureEngine terminated with error: %s", exc)
            with self._lock:
                self._last_error = str(exc)

    def _run_pcap_replay(self, pcap_path: Path) -> None:
        aggregator = self._make_aggregator()
        reader = PcapReader(str(pcap_path))
        last_flush_ts: float | None = None
        pkt_since_flush = 0

        try:
            for pkt in reader:
                if self._stop_event.is_set():
                    break
                parsed = parse_scapy_packet(pkt)
                if parsed is None:
                    continue

                with self._lock:
                    self._packets_processed += 1

                emitted = aggregator.ingest(parsed)
                pkt_since_flush += 1

                if last_flush_ts is None:
                    last_flush_ts = parsed.timestamp
                elif (
                    pkt_since_flush >= 100
                    or (parsed.timestamp - last_flush_ts) >= self.idle_timeout_seconds
                ):
                    emitted.extend(aggregator.flush_expired(parsed.timestamp))
                    last_flush_ts = parsed.timestamp
                    pkt_since_flush = 0

                with self._lock:
                    self._active_flows = aggregator.active_flow_count

                for flow in emitted:
                    self._emit_flow(flow)
                    if self.replay_delay_seconds > 0.0:
                        if self._stop_event.wait(timeout=self.replay_delay_seconds):
                            break
        finally:
            reader.close()

        for flow in aggregator.flush_all():
            self._emit_flow(flow)
        with self._lock:
            self._active_flows = 0

    def _run_csv_replay(self, csv_path: Path) -> None:
        feature_names = get_feature_names()
        df = pd.read_csv(csv_path, encoding="utf-8", low_memory=False)
        missing = [feat for feat in feature_names if feat not in df.columns]
        if missing:
            raise ValueError(f"Replay CSV is missing canonical features: {missing}")

        for feat in feature_names:
            df[feat] = pd.to_numeric(df[feat], errors="coerce").astype("float64")
        df[feature_names] = df[feature_names].replace([np.inf, -np.inf], np.nan)
        df = df.dropna(subset=feature_names).reset_index(drop=True)

        base_ts = time.time()
        for idx, row in df.iterrows():
            if self._stop_event.is_set():
                break

            features = {feat: float(row[feat]) for feat in feature_names}
            pkt_count = max(
                1,
                int(round(features["total_fwd_packets"] + features["total_bwd_packets"])),
            )
            duration_sec = max(0.0, features["flow_duration"] / 1_000_000.0)
            start_ts = base_ts + idx * 0.01
            end_ts = start_ts + duration_sec

            src_ip = f"10.0.{(idx // 250) % 250}.{(idx % 250) + 1}"
            dst_ip = f"198.51.100.{(idx % 250) + 1}"
            src_port = 10000 + (idx % 50000)
            dst_port = 443

            flow = FlowRecord(
                flow_id=f"TCP-{src_ip}:{src_port}-{dst_ip}:{dst_port}-{int(start_ts * 1_000_000)}",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol="TCP",
                start_time=start_ts,
                end_time=end_ts,
                packet_count=pkt_count,
                features=features,
            )

            with self._lock:
                self._packets_processed += pkt_count

            self._emit_flow(flow)
            if self.replay_delay_seconds > 0.0:
                if self._stop_event.wait(timeout=self.replay_delay_seconds):
                    break

    def _run_live_capture(self) -> None:
        aggregator = self._make_aggregator()

        def _handle_pkt(pkt: Any) -> None:
            parsed = parse_scapy_packet(pkt)
            if parsed is None:
                return
            with self._lock:
                self._packets_processed += 1
            emitted = aggregator.ingest(parsed)
            with self._lock:
                self._active_flows = aggregator.active_flow_count
            for flow in emitted:
                self._emit_flow(flow)

        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=self.interface or None,
                    prn=_handle_pkt,
                    store=False,
                    timeout=1.0,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
                expired = aggregator.flush_expired(time.time())
                with self._lock:
                    self._active_flows = aggregator.active_flow_count
                for flow in expired:
                    self._emit_flow(flow)
        except (PermissionError, OSError, RuntimeError) as exc:
            err_msg = (
                f"Live packet capture failed ({exc}). On Windows, ensure Npcap is installed "
                "with WinPcap API-compatible mode and run with appropriate privileges, "
                "or switch to CAPTURE_MODE=replay."
            )
            logger.error(err_msg)
            with self._lock:
                self._last_error = err_msg
        finally:
            for flow in aggregator.flush_all():
                self._emit_flow(flow)
            with self._lock:
                self._active_flows = 0
