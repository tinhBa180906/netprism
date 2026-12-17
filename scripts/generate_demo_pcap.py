"""Multi-profile synthetic PCAP generator for Replay Mode demos and benchmarking."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Any

import numpy as np
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

logger = logging.getLogger("netprism.scripts.generate_demo_pcap")


_ETH_CLIENT = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
_ETH_SERVER = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
_ETH_BCAST = Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")


def _build_payload(byte_len: int) -> bytes:
    payload_len = max(0, byte_len)
    return b"N" * payload_len


def generate_demo_pcap(output_path: Path | str, seed: int = 42) -> dict[str, Any]:
    """Generate a deterministic multi-profile PCAP file without Npcap."""
    rng = np.random.default_rng(seed)
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    packets: list[Any] = []
    base_ts = 1_700_000_000.0
    profile_counts: dict[str, int] = {}

    def _add_pkt(pkt: Any, ts: float, profile: str) -> None:
        pkt.time = float(ts)
        packets.append(pkt)
        profile_counts[profile] = profile_counts.get(profile, 0) + 1

    # 1. Streaming: large backward packets (~1250-1420B), small fwd ACKs (~60B), ~15-25ms IAT
    t = base_ts
    for i in range(40):
        if i % 3 == 0:
            pkt = (
                _ETH_CLIENT
                / IP(src="10.0.1.10", dst="198.51.100.10")
                / TCP(sport=51000, dport=443)
                / Raw(_build_payload(20))
            )
        else:
            size = int(rng.integers(1210, 1380))
            pkt = (
                _ETH_SERVER
                / IP(src="198.51.100.10", dst="10.0.1.10")
                / TCP(sport=443, dport=51000)
                / Raw(_build_payload(size))
            )
        t += float(rng.uniform(0.015, 0.025))
        _add_pkt(pkt, t, "streaming")

    # 2. VoIP: UDP symmetric small packets (~160-220B), steady ~20ms IAT
    t = base_ts + 2.0
    for i in range(40):
        payload_sz = int(rng.integers(132, 192))
        if i % 2 == 0:
            pkt = (
                _ETH_CLIENT
                / IP(src="10.0.1.11", dst="198.51.100.11")
                / UDP(sport=40000, dport=5060)
                / Raw(_build_payload(payload_sz))
            )
        else:
            pkt = (
                _ETH_SERVER
                / IP(src="198.51.100.11", dst="10.0.1.11")
                / UDP(sport=5060, dport=40000)
                / Raw(_build_payload(payload_sz))
            )
        t += 0.020
        _add_pkt(pkt, t, "voip")

    # 3. Browsing: intermittent short TCP bursts with longer pauses (~200-600ms IAT)
    t = base_ts + 4.0
    for i in range(20):
        is_fwd = i % 2 == 0
        payload_sz = int(rng.integers(80, 420))
        pkt = (
            (_ETH_CLIENT if is_fwd else _ETH_SERVER)
            / IP(
                src="10.0.1.12" if is_fwd else "198.51.100.12",
                dst="198.51.100.12" if is_fwd else "10.0.1.12",
            )
            / TCP(sport=52000 if is_fwd else 443, dport=443 if is_fwd else 52000)
            / Raw(_build_payload(payload_sz))
        )
        t += float(rng.uniform(0.20, 0.60))
        _add_pkt(pkt, t, "browsing")

    # 4. Download: saturated ~1420B backward packets with very short IAT (~2-5ms)
    t = base_ts + 12.0
    for i in range(50):
        if i % 5 == 0:
            pkt = (
                _ETH_CLIENT
                / IP(src="10.0.1.13", dst="198.51.100.13")
                / TCP(sport=53000, dport=443)
                / Raw(_build_payload(20))
            )
        else:
            pkt = (
                _ETH_SERVER
                / IP(src="198.51.100.13", dst="10.0.1.13")
                / TCP(sport=443, dport=53000)
                / Raw(_build_payload(1380))
            )
        t += float(rng.uniform(0.002, 0.005))
        _add_pkt(pkt, t, "download")

    # 5. Anomaly burst: high-rate synthetic PortScan/DDoS bursts (tiny fwd, ultra-low IAT)
    t = base_ts + 14.0
    for _ in range(60):
        pkt = (
            _ETH_CLIENT
            / IP(src="10.0.1.99", dst="198.51.100.99")
            / TCP(sport=60000, dport=22)
            / Raw(_build_payload(12))
        )
        t += 0.0001
        _add_pkt(pkt, t, "anomaly_burst")

    # Minor ARP noise to verify filtering
    for i in range(4):
        arp = _ETH_BCAST / ARP()
        _add_pkt(arp, base_ts + 1.0 + i * 0.5, "arp_noise")

    packets.sort(key=lambda p: float(p.time))
    wrpcap(str(out_path), packets)

    return {
        "output_path": str(out_path),
        "total_packets": len(packets),
        "profiles": profile_counts,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for demo PCAP generation."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    parser = argparse.ArgumentParser(description="Generate a synthetic multi-profile demo PCAP.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/sample_pcaps/demo_traffic.pcap"),
        help="Destination .pcap path (default: data/sample_pcaps/demo_traffic.pcap).",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42).")
    args = parser.parse_args(argv)

    summary = generate_demo_pcap(args.output, seed=args.seed)
    logger.info(
        "Generated %d packets at '%s' (%s)",
        summary["total_packets"],
        summary["output_path"],
        summary["profiles"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
