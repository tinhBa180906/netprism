"""Bidirectional network flow aggregator aligned to the 18 canonical features."""

from __future__ import annotations

import logging
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

from ai_core.schemas.loader import get_feature_names
from backend.app.sniffer.packet_parser import PacketRecord

logger = logging.getLogger("netprism.backend.sniffer.flow_aggregator")

Endpoint = tuple[str, int]
FlowKey = tuple[Endpoint, Endpoint, str]


@dataclass(frozen=True)
class FlowRecord:
    """Completed bidirectional flow separating UI/DB metadata from ML features."""

    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: float
    end_time: float
    packet_count: int
    features: dict[str, float]

    def to_feature_dataframe(self) -> pd.DataFrame:
        """Return a 1-row DataFrame with columns strictly ordered per feature_schema.json."""
        feature_names = get_feature_names()
        row = {name: float(self.features[name]) for name in feature_names}
        return pd.DataFrame([row], columns=feature_names, dtype="float64")

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable flow metadata and canonical features."""
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": float(self.start_time),
            "end_time": float(self.end_time),
            "packet_count": int(self.packet_count),
            "features": {k: float(v) for k, v in self.features.items()},
        }


@dataclass
class _ActiveFlow:
    """Internal mutable state for an in-progress bidirectional flow window."""

    fwd_endpoint: Endpoint
    bwd_endpoint: Endpoint
    protocol: str
    start_time: float
    last_seen: float
    packets: list[PacketRecord] = field(default_factory=list)


class FlowAggregator:
    """Stateful bidirectional flow aggregator with active/idle timeouts and memory cap."""

    def __init__(
        self,
        active_timeout_seconds: float = 15.0,
        idle_timeout_seconds: float = 5.0,
        min_packets: int = 2,
        max_active_flows: int = 10_000,
    ) -> None:
        if active_timeout_seconds <= 0:
            raise ValueError("active_timeout_seconds must be > 0.")
        if idle_timeout_seconds <= 0:
            raise ValueError("idle_timeout_seconds must be > 0.")
        if min_packets < 1:
            raise ValueError("min_packets must be >= 1.")
        if max_active_flows < 1:
            raise ValueError("max_active_flows must be >= 1.")

        self.active_timeout_seconds = float(active_timeout_seconds)
        self.idle_timeout_seconds = float(idle_timeout_seconds)
        self.min_packets = int(min_packets)
        self.max_active_flows = int(max_active_flows)

        self._feature_names = get_feature_names()
        self._active_flows: OrderedDict[FlowKey, _ActiveFlow] = OrderedDict()

    @property
    def active_flow_count(self) -> int:
        """Return number of currently tracked active flows."""
        return len(self._active_flows)

    @staticmethod
    def _make_key(packet: PacketRecord) -> FlowKey:
        ep_a: Endpoint = (packet.src_ip, packet.src_port)
        ep_b: Endpoint = (packet.dst_ip, packet.dst_port)
        if ep_a <= ep_b:
            return (ep_a, ep_b, packet.protocol)
        return (ep_b, ep_a, packet.protocol)

    def _open_flow(self, key: FlowKey, packet: PacketRecord) -> None:
        self._active_flows[key] = _ActiveFlow(
            fwd_endpoint=(packet.src_ip, packet.src_port),
            bwd_endpoint=(packet.dst_ip, packet.dst_port),
            protocol=packet.protocol,
            start_time=packet.timestamp,
            last_seen=packet.timestamp,
            packets=[packet],
        )

    def _finalize_flow(self, active: _ActiveFlow) -> FlowRecord | None:
        if len(active.packets) < self.min_packets:
            return None

        ordered_pkts = sorted(active.packets, key=lambda p: p.timestamp)
        times = np.array([p.timestamp for p in ordered_pkts], dtype=np.float64)
        all_lens = np.array([p.length for p in ordered_pkts], dtype=np.float64)

        fwd_lens = np.array(
            [
                p.length
                for p in ordered_pkts
                if (p.src_ip, p.src_port) == active.fwd_endpoint
            ],
            dtype=np.float64,
        )
        bwd_lens = np.array(
            [
                p.length
                for p in ordered_pkts
                if (p.src_ip, p.src_port) != active.fwd_endpoint
            ],
            dtype=np.float64,
        )

        start_time = float(times[0])
        end_time = float(times[-1])
        duration_sec = max(0.0, end_time - start_time)
        duration_us = duration_sec * 1_000_000.0
        iats_us = np.diff(times) * 1_000_000.0

        computed: dict[str, float] = {
            "flow_duration": float(duration_us),
            "total_fwd_packets": float(len(fwd_lens)),
            "total_bwd_packets": float(len(bwd_lens)),
            "total_fwd_bytes": float(fwd_lens.sum()) if len(fwd_lens) > 0 else 0.0,
            "total_bwd_bytes": float(bwd_lens.sum()) if len(bwd_lens) > 0 else 0.0,
            "fwd_pkt_len_max": float(fwd_lens.max()) if len(fwd_lens) > 0 else 0.0,
            "fwd_pkt_len_mean": float(fwd_lens.mean()) if len(fwd_lens) > 0 else 0.0,
            "bwd_pkt_len_max": float(bwd_lens.max()) if len(bwd_lens) > 0 else 0.0,
            "bwd_pkt_len_mean": float(bwd_lens.mean()) if len(bwd_lens) > 0 else 0.0,
            "pkt_len_min": float(all_lens.min()),
            "pkt_len_max": float(all_lens.max()),
            "pkt_len_mean": float(all_lens.mean()),
            "pkt_len_std": float(all_lens.std(ddof=1)) if len(all_lens) > 1 else 0.0,
            "flow_bytes_per_sec": (
                float(all_lens.sum() / duration_sec) if duration_sec > 0.0 else 0.0
            ),
            "flow_packets_per_sec": (
                float(len(all_lens) / duration_sec) if duration_sec > 0.0 else 0.0
            ),
            "flow_iat_mean": float(iats_us.mean()) if len(iats_us) > 0 else 0.0,
            "flow_iat_std": float(iats_us.std(ddof=1)) if len(iats_us) > 1 else 0.0,
            "down_up_ratio": (
                float(len(bwd_lens) / len(fwd_lens)) if len(fwd_lens) > 0 else 0.0
            ),
        }

        ordered_features = {name: computed[name] for name in self._feature_names}
        src_ip, src_port = active.fwd_endpoint
        dst_ip, dst_port = active.bwd_endpoint
        flow_id = (
            f"{active.protocol}-{src_ip}:{src_port}-{dst_ip}:{dst_port}-"
            f"{int(start_time * 1_000_000)}"
        )

        return FlowRecord(
            flow_id=flow_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=active.protocol,
            start_time=start_time,
            end_time=end_time,
            packet_count=len(ordered_pkts),
            features=ordered_features,
        )

    def ingest(self, packet: PacketRecord) -> list[FlowRecord]:
        """Ingest a PacketRecord and return any completed FlowRecords."""
        emitted: list[FlowRecord] = []
        key = self._make_key(packet)

        if key in self._active_flows:
            active = self._active_flows[key]
            if (packet.timestamp - active.start_time) >= self.active_timeout_seconds:
                finished = self._active_flows.pop(key)
                record = self._finalize_flow(finished)
                if record is not None:
                    emitted.append(record)
                self._open_flow(key, packet)
            else:
                active.packets.append(packet)
                active.last_seen = max(active.last_seen, packet.timestamp)
                self._active_flows.move_to_end(key)
            return emitted

        while len(self._active_flows) >= self.max_active_flows:
            _, evicted = self._active_flows.popitem(last=False)
            logger.warning(
                "Active flow capacity (%d) reached; evicting oldest flow (%s:%d -> %s:%d).",
                self.max_active_flows,
                evicted.fwd_endpoint[0],
                evicted.fwd_endpoint[1],
                evicted.bwd_endpoint[0],
                evicted.bwd_endpoint[1],
            )
            record = self._finalize_flow(evicted)
            if record is not None:
                emitted.append(record)

        self._open_flow(key, packet)
        return emitted

    def flush_expired(self, now_timestamp: float) -> list[FlowRecord]:
        """Finalize and remove flows whose idle time meets or exceeds idle_timeout_seconds."""
        expired_keys = [
            key
            for key, active in self._active_flows.items()
            if (now_timestamp - active.last_seen) >= self.idle_timeout_seconds
        ]
        emitted: list[FlowRecord] = []
        for key in expired_keys:
            active = self._active_flows.pop(key)
            record = self._finalize_flow(active)
            if record is not None:
                emitted.append(record)
        return emitted

    def flush_all(self) -> list[FlowRecord]:
        """Finalize and clear all remaining active flows."""
        emitted: list[FlowRecord] = []
        while self._active_flows:
            _, active = self._active_flows.popitem(last=False)
            record = self._finalize_flow(active)
            if record is not None:
                emitted.append(record)
        return emitted
