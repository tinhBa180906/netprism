"""End-to-end tests for demo PCAP generator, drift evaluator, and system benchmarks."""

from __future__ import annotations

import json
from pathlib import Path

from scapy.utils import PcapReader

from ai_core.schemas.loader import get_feature_names
from backend.app.sniffer.flow_aggregator import FlowAggregator
from backend.app.sniffer.packet_parser import parse_scapy_packet
from scripts.benchmark_system import _train_synthetic_models, run_system_benchmarks
from scripts.evaluate_pcap import evaluate_pcap_file
from scripts.evaluate_pcap import main as eval_cli_main
from scripts.generate_demo_pcap import generate_demo_pcap


def test_generate_demo_pcap_and_parse(tmp_path: Path) -> None:
    """Verify generate_demo_pcap produces valid multi-profile PCAP parseable by FlowAggregator."""
    pcap_path = tmp_path / "demo.pcap"
    summary = generate_demo_pcap(pcap_path, seed=42)

    assert pcap_path.is_file()
    assert summary["total_packets"] == 214
    assert set(summary["profiles"].keys()) == {
        "streaming",
        "voip",
        "browsing",
        "download",
        "anomaly_burst",
        "arp_noise",
    }

    agg = FlowAggregator(min_packets=2)
    reader = PcapReader(str(pcap_path))
    flows = []
    try:
        for pkt in reader:
            parsed = parse_scapy_packet(pkt)
            if parsed is not None:
                flows.extend(agg.ingest(parsed))
    finally:
        reader.close()
    flows.extend(agg.flush_all())

    assert len(flows) == 5
    protocols = {f.protocol for f in flows}
    assert protocols == {"TCP", "UDP"}


def test_evaluate_pcap_with_and_without_drift_summary(tmp_path: Path) -> None:
    """Verify evaluate_pcap_file outputs distributions, latency, and drift comparison."""
    models_dir = _train_synthetic_models(tmp_path / "ml")
    pcap_path = tmp_path / "demo.pcap"
    generate_demo_pcap(pcap_path, seed=42)

    # Without preprocess_summary.json
    report_no_drift = evaluate_pcap_file(
        pcap_path=pcap_path,
        models_dir=models_dir,
        report_path=tmp_path / "eval_no_drift.json",
        preprocess_summary_path=tmp_path / "missing_summary.json",
    )
    assert report_no_drift["flows_extracted"] == 5
    assert report_no_drift["drift_comparison"]["available"] is False
    assert (tmp_path / "eval_no_drift.json").is_file()

    # With mock preprocess_summary.json
    feature_names = get_feature_names()
    mock_prep = {
        "train_feature_stats": {
            feat: {"min": 0.0, "mean": 100.0, "max": 500.0} for feat in feature_names
        }
    }
    prep_path = tmp_path / "preprocess_summary.json"
    prep_path.write_text(json.dumps(mock_prep), encoding="utf-8")

    report_with_drift = evaluate_pcap_file(
        pcap_path=pcap_path,
        models_dir=models_dir,
        report_path=tmp_path / "eval_with_drift.json",
        preprocess_summary_path=prep_path,
    )
    drift = report_with_drift["drift_comparison"]
    assert drift["available"] is True
    assert drift["out_of_range_count"] >= 1
    assert "flow_duration" in drift["features"]

    # Missing PCAP CLI returns exit code 1 cleanly
    assert eval_cli_main(["--pcap", str(tmp_path / "nope.pcap")]) == 1


def test_run_system_benchmarks_e2e(tmp_path: Path) -> None:
    """Verify full 3-part benchmark suite passes SLA and writes valid JSON report."""
    report_path = tmp_path / "bench_report.json"
    report = run_system_benchmarks(
        report_path=report_path,
        use_synthetic_models=True,
        packet_count=1000,
        flow_burst=30,
    )

    assert report_path.is_file()
    agg = report["flow_aggregator_throughput"]
    assert agg["packet_count"] == 1000
    assert agg["flows_emitted"] > 0
    assert agg["all_features_finite"] is True

    inf = report["inference_latency_sla"]
    assert inf["single_flow_ms"]["p50"] < 50.0
    assert inf["batch_flows_per_sec"] > 0.0

    e2e = report["e2e_backend_burst"]
    assert e2e["flows_persisted_db"] > 0
    assert e2e["db_matches_ws"] is True
