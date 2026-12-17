"""Lightweight packet abstraction and Scapy IPv4 TCP/UDP parser."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Literal

from scapy.layers.inet import IP, TCP, UDP

logger = logging.getLogger("netprism.backend.sniffer.packet_parser")


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """Normalized IPv4 TCP/UDP packet metadata for flow aggregation."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Literal["TCP", "UDP"]
    length: int


def parse_scapy_packet(pkt: Any) -> PacketRecord | None:
    """Extract a PacketRecord from a Scapy packet, or return None if unsupported."""
    if pkt is None:
        return None

    try:
        if not pkt.haslayer(IP):
            return None

        ip_layer = pkt[IP]
        protocol: Literal["TCP", "UDP"]
        if pkt.haslayer(TCP):
            protocol = "TCP"
            l4_layer = pkt[TCP]
        elif pkt.haslayer(UDP):
            protocol = "UDP"
            l4_layer = pkt[UDP]
        else:
            return None

        length = max(0, int(len(ip_layer)))
        timestamp = float(pkt.time)
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        src_port = int(l4_layer.sport)
        dst_port = int(l4_layer.dport)

        return PacketRecord(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=length,
        )
    except Exception as exc:
        logger.debug("Skipping malformed packet: %s", exc)
        return None
