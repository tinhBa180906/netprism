"""PCAP-to-AI diagnostic and feature-drift evaluation CLI."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
from scapy.utils import PcapReader

from ai_core.schemas.loader import get_feature_names
from backend.app.inference.predictor import MultiModelInferenceService
from backend.app.sniffer.flow_aggregator import FlowAggregator, FlowRecord
from backend.app.sniffer.packet_parser import parse_scapy_packet

logger = logging.getLogger("netprism.scripts.evaluate_pcap")


def _compute_drift_comparison(
    feature_summary: dict[str, dict[str, float]],
    preprocess_summary_path: Path | None,
) -> dict[str, Any]:
    if preprocess_summary_path is None or not preprocess_summary_path.is_file():
        return {
            "available": False,
            "reason": (
                f"Preprocess summary not found at '{preprocess_summary_path}'; "
                "skipping training distribution drift comparison."
            ),
        }

    with preprocess_summary_path.open("r", encoding="utf-8") as fh:
        prep_summary = json.load(fh)

    train_stats = prep_summary.get("train_feature_stats")
    if not isinstance(train_stats, dict) or not train_stats:
        return {
            "available": False,
            "reason": "preprocess_summary.json does not contain 'train_feature_stats'.",
        }

    per_feature: dict[str, dict[str, Any]] = {}
    out_of_range_features: list[str] = []

    for feat, pcap_stats in feature_summary.items():
        if feat not in train_stats:
            continue
        t_min = float(train_stats[feat]["min"])
        t_mean = float(train_stats[feat]["mean"])
        t_max = float(train_stats[feat]["max"])
        p_mean = float(pcap_stats["mean"])

        outside_range = p_mean < t_min or p_mean > t_max
        mean_ratio = float(p_mean / t_mean) if abs(t_mean) > 1e-9 else None
        if outside_range:
            out_of_range_features.append(feat)

        per_feature[feat] = {
            "pcap_mean": p_mean,
            "train_min": t_min,
            "train_mean": t_mean,
            "train_max": t_max,
            "outside_train_range": outside_range,
            "pcap_to_train_mean_ratio": mean_ratio,
        }

    return {
        "available": True,
        "preprocess_summary_path": str(preprocess_summary_path),
        "out_of_range_count": len(out_of_range_features),
        "out_of_range_features": out_of_range_features,
        "features": per_feature,
    }


def evaluate_pcap_file(
    pcap_path: Path | str,
    models_dir: Path | str,
    report_path: Path | str | None = None,
    preprocess_summary_path: Path | str | None = None,
    active_timeout: float = 15.0,
    idle_timeout: float = 5.0,
) -> dict[str, Any]:
    """Stream a PCAP through FlowAggregator and MultiModelInferenceService and report."""
    pcap_file = Path(pcap_path)
    if not pcap_file.is_file():
        raise FileNotFoundError(f"PCAP file not found: {pcap_file}")

    service = MultiModelInferenceService(models_dir, auto_load=False)
    service.load_models(strict=True)

    aggregator = FlowAggregator(
        active_timeout_seconds=active_timeout,
        idle_timeout_seconds=idle_timeout,
        min_packets=2,
    )

    packets_read = 0
    ip_l4_packets = 0
    flows: list[FlowRecord] = []

    reader = PcapReader(str(pcap_file))
    try:
        for pkt in reader:
            packets_read += 1
            parsed = parse_scapy_packet(pkt)
            if parsed is None:
                continue
            ip_l4_packets += 1
            flows.extend(aggregator.ingest(parsed))
            if ip_l4_packets % 200 == 0:
                flows.extend(aggregator.flush_expired(parsed.timestamp))
    finally:
        reader.close()

    flows.extend(aggregator.flush_all())

    results = service.predict_flows(flows)
    feature_names = get_feature_names()

    proto_counts = Counter(f.protocol for f in flows)
    anon_counts = Counter(r.anonymity["label"] for r in results)
    behav_counts = Counter(r.behavior["label"] for r in results)
    alert_counts = Counter(r.alert_level for r in results)
    reason_counts = Counter(reason for r in results for reason in r.alert_reasons)

    if results:
        latencies = np.array([r.inference_latency_ms for r in results], dtype=float)
        latency_stats = {
            "mean": float(np.mean(latencies)),
            "p50": float(np.percentile(latencies, 50)),
            "p95": float(np.percentile(latencies, 95)),
            "p99": float(np.percentile(latencies, 99)),
            "max": float(np.max(latencies)),
        }
    else:
        latency_stats = {"mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}

    feature_summary: dict[str, dict[str, float]] = {}
    for feat in feature_names:
        vals = np.array([f.features[feat] for f in flows], dtype=float)
        if len(vals) > 0:
            feature_summary[feat] = {
                "min": float(np.min(vals)),
                "mean": float(np.mean(vals)),
                "p50": float(np.percentile(vals, 50)),
                "p95": float(np.percentile(vals, 95)),
                "max": float(np.max(vals)),
            }
        else:
            feature_summary[feat] = {
                "min": 0.0,
                "mean": 0.0,
                "p50": 0.0,
                "p95": 0.0,
                "max": 0.0,
            }

    prep_path = Path(preprocess_summary_path) if preprocess_summary_path is not None else None
    drift_comparison = _compute_drift_comparison(feature_summary, prep_path)

    report: dict[str, Any] = {
        "pcap_path": str(pcap_file),
        "packets_read": int(packets_read),
        "ip_l4_packets": int(ip_l4_packets),
        "flows_extracted": int(len(flows)),
        "protocols": dict(proto_counts),
        "anonymity_distribution": dict(anon_counts),
        "behavior_distribution": dict(behav_counts),
        "alert_level_distribution": dict(alert_counts),
        "top_alert_reasons": [
            {"reason": k, "count": int(v)} for k, v in reason_counts.most_common(10)
        ],
        "latency_ms": latency_stats,
        "feature_summary": feature_summary,
        "drift_comparison": drift_comparison,
    }

    if report_path is not None:
        out = Path(report_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

    return report


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for PCAP evaluation and feature-drift diagnostics."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    parser = argparse.ArgumentParser(description="Evaluate a PCAP file against trained AI models.")
    parser.add_argument("--pcap", type=Path, required=True, help="Input .pcap/.pcapng file.")
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=Path("artifacts/models"),
        help="Directory containing trained .joblib bundles.",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("artifacts/reports/pcap_evaluation_report.json"),
        help="Destination JSON report path.",
    )
    parser.add_argument(
        "--preprocess-summary",
        type=Path,
        default=Path("data/processed/preprocess_summary.json"),
        help="Optional preprocess_summary.json for feature drift comparison.",
    )
    parser.add_argument("--active-timeout", type=float, default=15.0)
    parser.add_argument("--idle-timeout", type=float, default=5.0)
    args = parser.parse_args(argv)

    try:
        report = evaluate_pcap_file(
            pcap_path=args.pcap,
            models_dir=args.models_dir,
            report_path=args.report,
            preprocess_summary_path=args.preprocess_summary,
            active_timeout=args.active_timeout,
            idle_timeout=args.idle_timeout,
        )
    except Exception as exc:
        logger.error("PCAP evaluation failed: %s", exc)
        return 1

    logger.info(
        "Evaluated '%s': packets=%d ip_l4=%d flows=%d alerts=%s",
        report["pcap_path"],
        report["packets_read"],
        report["ip_l4_packets"],
        report["flows_extracted"],
        report["alert_level_distribution"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
