"""Unit tests for packet_parser and bidirectional FlowAggregator."""

from __future__ import annotations

import math

import numpy as np
import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from ai_core.schemas.loader import get_feature_names, get_forbidden_columns, normalize_column_name
from backend.app.sniffer import FlowAggregator, PacketRecord, parse_scapy_packet


def test_exact_18_features_math_verification() -> None:
    """Verify all 18 canonical features match hand-calculated values for a 4-packet flow."""
    # Packet sequence:
    # t=100.0s: fwd len=100
    # t=100.5s: bwd len=200
    # t=101.0s: fwd len=300
    # t=102.0s: bwd len=400
    # duration = 2.0s = 2_000_000 us
    # fwd lens = [100, 300] -> sum=400, max=300, mean=200
    # bwd lens = [200, 400] -> sum=600, max=400, mean=300
    # all lens = [100, 200, 300, 400] -> sum=1000, min=100, max=400, mean=250
    # pkt_len_std (ddof=1) = sqrt(((150^2 + 50^2 + 50^2 + 150^2) / 3)) = sqrt(50000/3)
    # bytes/s = 1000 / 2.0 = 500.0, packets/s = 4 / 2.0 = 2.0
    # iats_us = [500_000, 500_000, 1_000_000] -> mean = 2_000_000 / 3
    # iat_std (ddof=1) = std([500_000, 500_000, 1_000_000], ddof=1)
    # down_up_ratio = 2 / 2 = 1.0
    agg = FlowAggregator(active_timeout_seconds=15.0, idle_timeout_seconds=5.0, min_packets=2)

    packets = [
        PacketRecord(100.0, "10.0.0.1", "10.0.0.2", 50000, 443, "TCP", 100),
        PacketRecord(100.5, "10.0.0.2", "10.0.0.1", 443, 50000, "TCP", 200),
        PacketRecord(101.0, "10.0.0.1", "10.0.0.2", 50000, 443, "TCP", 300),
        PacketRecord(102.0, "10.0.0.2", "10.0.0.1", 443, 50000, "TCP", 400),
    ]
    for pkt in packets:
        assert agg.ingest(pkt) == []

    assert agg.active_flow_count == 1
    flows = agg.flush_all()
    assert len(flows) == 1
    assert agg.active_flow_count == 0

    flow = flows[0]
    assert flow.src_ip == "10.0.0.1"
    assert flow.dst_ip == "10.0.0.2"
    assert flow.src_port == 50000
    assert flow.dst_port == 443
    assert flow.protocol == "TCP"
    assert flow.packet_count == 4

    f = flow.features
    expected_pkt_std = math.sqrt(50_000.0 / 3.0)
    expected_iat_mean = 2_000_000.0 / 3.0
    expected_iat_std = float(np.std([500_000.0, 500_000.0, 1_000_000.0], ddof=1))

    assert f["flow_duration"] == pytest.approx(2_000_000.0)
    assert f["total_fwd_packets"] == pytest.approx(2.0)
    assert f["total_bwd_packets"] == pytest.approx(2.0)
    assert f["total_fwd_bytes"] == pytest.approx(400.0)
    assert f["total_bwd_bytes"] == pytest.approx(600.0)
    assert f["fwd_pkt_len_max"] == pytest.approx(300.0)
    assert f["fwd_pkt_len_mean"] == pytest.approx(200.0)
    assert f["bwd_pkt_len_max"] == pytest.approx(400.0)
    assert f["bwd_pkt_len_mean"] == pytest.approx(300.0)
    assert f["pkt_len_min"] == pytest.approx(100.0)
    assert f["pkt_len_max"] == pytest.approx(400.0)
    assert f["pkt_len_mean"] == pytest.approx(250.0)
    assert f["pkt_len_std"] == pytest.approx(expected_pkt_std)
    assert f["flow_bytes_per_sec"] == pytest.approx(500.0)
    assert f["flow_packets_per_sec"] == pytest.approx(2.0)
    assert f["flow_iat_mean"] == pytest.approx(expected_iat_mean)
    assert f["flow_iat_std"] == pytest.approx(expected_iat_std)
    assert f["down_up_ratio"] == pytest.approx(1.0)

    # Schema & anti-leakage verification
    df = flow.to_feature_dataframe()
    canonical = get_feature_names()
    assert list(df.columns) == canonical
    assert list(f.keys()) == canonical
    assert np.isfinite(df.to_numpy()).all()

    forbidden_norm = {normalize_column_name(c) for c in get_forbidden_columns()}
    assert all(normalize_column_name(col) not in forbidden_norm for col in df.columns)

    as_dict = flow.to_dict()
    assert as_dict["flow_id"].startswith("TCP-10.0.0.1:50000-10.0.0.2:443-")


def test_edge_cases_zero_duration_unidirectional_min_packets_and_out_of_order() -> None:
    """Verify zero-duration, unidirectional, min_packets=2, and out-of-order safety."""
    agg = FlowAggregator(min_packets=2)

    # 1. Zero-duration unidirectional flow (2 packets at identical timestamp)
    agg.ingest(PacketRecord(10.0, "192.168.1.10", "1.1.1.1", 1234, 53, "UDP", 64))
    agg.ingest(PacketRecord(10.0, "192.168.1.10", "1.1.1.1", 1234, 53, "UDP", 80))

    # 2. Single-packet noise flow (should be discarded on flush)
    agg.ingest(PacketRecord(10.0, "192.168.1.20", "8.8.8.8", 2222, 53, "UDP", 60))

    # 3. Out-of-order timestamps within same flow
    agg.ingest(PacketRecord(20.5, "10.0.0.5", "10.0.0.6", 9000, 80, "TCP", 120))
    agg.ingest(PacketRecord(20.0, "10.0.0.6", "10.0.0.5", 80, 9000, "TCP", 140))

    flows = agg.flush_all()
    assert len(flows) == 2

    zero_dur = flows[0].features
    assert zero_dur["flow_duration"] == 0.0
    assert zero_dur["flow_bytes_per_sec"] == 0.0
    assert zero_dur["flow_packets_per_sec"] == 0.0
    assert zero_dur["bwd_pkt_len_max"] == 0.0
    assert zero_dur["bwd_pkt_len_mean"] == 0.0
    assert zero_dur["down_up_ratio"] == 0.0

    ooo_flow = flows[1].features
    assert ooo_flow["flow_duration"] == pytest.approx(500_000.0)
    assert ooo_flow["flow_iat_mean"] == pytest.approx(500_000.0)


def test_active_window_idle_expiration_and_memory_cap() -> None:
    """Verify active timeout splitting, idle expiration, and max_active_flows eviction."""
    agg = FlowAggregator(
        active_timeout_seconds=10.0,
        idle_timeout_seconds=5.0,
        min_packets=2,
        max_active_flows=2,
    )

    # Active window splitting on flow A
    assert agg.ingest(PacketRecord(0.0, "10.0.0.1", "10.0.0.2", 1000, 443, "TCP", 100)) == []
    assert agg.ingest(PacketRecord(4.0, "10.0.0.2", "10.0.0.1", 443, 1000, "TCP", 200)) == []
    emitted_active = agg.ingest(
        PacketRecord(10.5, "10.0.0.1", "10.0.0.2", 1000, 443, "TCP", 150)
    )
    assert len(emitted_active) == 1
    assert emitted_active[0].packet_count == 2
    assert agg.active_flow_count == 1  # New window opened with packet at t=10.5

    # Open flow B (2 packets so eviction emits it)
    agg.ingest(PacketRecord(11.0, "10.0.0.3", "10.0.0.4", 2000, 80, "TCP", 100))
    agg.ingest(PacketRecord(11.5, "10.0.0.4", "10.0.0.3", 80, 2000, "TCP", 120))
    assert agg.active_flow_count == 2

    # Open flow C -> exceeds max_active_flows=2, must evict oldest (flow A, last_seen=10.5)
    # Flow A only had 1 packet in its second window, so min_packets=2 discards it cleanly
    emitted_evict = agg.ingest(
        PacketRecord(12.0, "10.0.0.5", "10.0.0.6", 3000, 80, "TCP", 100)
    )
    assert agg.active_flow_count == 2
    assert emitted_evict == []

    # Add second packet to flow C at t=14.0
    agg.ingest(PacketRecord(14.0, "10.0.0.6", "10.0.0.5", 80, 3000, "TCP", 110))

    # Flush expired at t=17.0: flow B (last_seen=11.5, idle=5.5 >= 5.0) expires; flow C stays
    expired = agg.flush_expired(17.0)
    assert len(expired) == 1
    assert expired[0].src_ip == "10.0.0.3"
    assert agg.active_flow_count == 1


def test_scapy_packet_parser_in_memory() -> None:
    """Verify parse_scapy_packet extracts IPv4 TCP/UDP and ignores ARP/ICMP/None."""
    tcp_pkt = Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / TCP(sport=5555, dport=443) / b"hello"
    tcp_pkt.time = 12345.678
    parsed_tcp = parse_scapy_packet(tcp_pkt)
    assert parsed_tcp is not None
    assert parsed_tcp.protocol == "TCP"
    assert parsed_tcp.src_ip == "10.1.1.1"
    assert parsed_tcp.dst_ip == "10.1.1.2"
    assert parsed_tcp.src_port == 5555
    assert parsed_tcp.dst_port == 443
    assert parsed_tcp.length == len(tcp_pkt[IP])
    assert parsed_tcp.timestamp == pytest.approx(12345.678)

    udp_pkt = Ether() / IP(src="10.1.1.1", dst="8.8.8.8") / UDP(sport=6000, dport=53) / b"dns"
    udp_pkt.time = 12346.0
    parsed_udp = parse_scapy_packet(udp_pkt)
    assert parsed_udp is not None
    assert parsed_udp.protocol == "UDP"

    arp_pkt = Ether() / ARP()
    icmp_pkt = Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / ICMP()
    assert parse_scapy_packet(arp_pkt) is None
    assert parse_scapy_packet(icmp_pkt) is None
    assert parse_scapy_packet(None) is None


def test_flow_aggregator_invalid_args() -> None:
    """Verify constructor validates timeout, min_packets, and capacity arguments."""
    with pytest.raises(ValueError):
        FlowAggregator(active_timeout_seconds=0)
    with pytest.raises(ValueError):
        FlowAggregator(idle_timeout_seconds=-1)
    with pytest.raises(ValueError):
        FlowAggregator(min_packets=0)
    with pytest.raises(ValueError):
        FlowAggregator(max_active_flows=0)
