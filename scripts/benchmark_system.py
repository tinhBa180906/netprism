"""Quantitative performance & stress benchmark suite for NetPrism ETA."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from fastapi.testclient import TestClient

from ai_core.anomaly import train_and_evaluate_anomaly
from ai_core.schemas.loader import get_feature_names
from ai_core.training import run_supervised_training
from backend.app.core.config import Settings
from backend.app.inference.predictor import MultiModelInferenceService
from backend.app.main import create_app
from backend.app.sniffer.flow_aggregator import FlowAggregator, FlowRecord
from backend.app.sniffer.packet_parser import PacketRecord
from scripts.generate_demo_pcap import generate_demo_pcap

logger = logging.getLogger("netprism.scripts.benchmark_system")


def _train_synthetic_models(base_dir: Path, seed: int = 42) -> Path:
    """Train fast lightweight 3-model bundles in base_dir/models for benchmarking."""
    rng = np.random.default_rng(seed)
    feature_names = get_feature_names()
    data_dir = base_dir / "processed"
    models_dir = base_dir / "models"
    reports_dir = base_dir / "reports"
    data_dir.mkdir(parents=True, exist_ok=True)

    anon_classes = ["normal", "vpn", "tor"]
    behav_classes = ["browsing", "chat", "streaming", "voip"]

    def _make_split(n_per_combo: int) -> pd.DataFrame:
        rows: list[dict[str, object]] = []
        for a_idx, anon in enumerate(anon_classes):
            for b_idx, behav in enumerate(behav_classes):
                for _ in range(n_per_combo):
                    row: dict[str, object] = {}
                    for f_idx, feat in enumerate(feature_names):
                        base = (a_idx + 1) * 50.0 + (b_idx + 1) * 15.0 + f_idx
                        row[feat] = float(max(0.0, base + rng.normal(0.0, 2.0)))
                    row["anonymity_label"] = anon
                    row["behavior_label"] = behav
                    rows.append(row)
        return pd.DataFrame(rows)

    _make_split(12).to_csv(data_dir / "train.csv", index=False, encoding="utf-8")
    _make_split(4).to_csv(data_dir / "val.csv", index=False, encoding="utf-8")
    _make_split(4).to_csv(data_dir / "test.csv", index=False, encoding="utf-8")

    run_supervised_training(
        data_dir=data_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        n_estimators=15,
        rf_max_depth=8,
        xgb_max_depth=4,
        random_state=seed,
    )
    train_and_evaluate_anomaly(
        data_dir=data_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        n_estimators=15,
        random_state=seed,
    )
    return models_dir


def benchmark_flow_aggregator(packet_count: int = 5000) -> dict[str, Any]:
    """Benchmark FlowAggregator throughput and eviction across concurrent 5-tuples."""
    aggregator = FlowAggregator(
        active_timeout_seconds=15.0,
        idle_timeout_seconds=5.0,
        min_packets=2,
        max_active_flows=200,
    )

    n_flows = 250
    packets: list[PacketRecord] = []
    for i in range(packet_count):
        flow_idx = (i // 4) % n_flows
        is_fwd = i % 2 == 0
        client_ip = f"10.0.{flow_idx // 250}.{(flow_idx % 250) + 1}"
        server_ip = "198.51.100.10"
        c_port = 10000 + flow_idx
        s_port = 443
        packets.append(
            PacketRecord(
                timestamp=1000.0 + i * 0.001,
                src_ip=client_ip if is_fwd else server_ip,
                dst_ip=server_ip if is_fwd else client_ip,
                src_port=c_port if is_fwd else s_port,
                dst_port=s_port if is_fwd else c_port,
                protocol="TCP" if flow_idx % 3 != 0 else "UDP",
                length=64 + (i % 1200),
            )
        )

    emitted: list[FlowRecord] = []
    t0 = time.perf_counter()
    for pkt in packets:
        emitted.extend(aggregator.ingest(pkt))
    emitted.extend(aggregator.flush_all())
    elapsed_sec = max(time.perf_counter() - t0, 1e-9)

    for flow in emitted:
        vals = np.array(list(flow.features.values()), dtype=float)
        if not np.isfinite(vals).all():
            raise AssertionError(f"Non-finite feature emitted in flow {flow.flow_id}")

    return {
        "packet_count": int(packet_count),
        "flows_emitted": int(len(emitted)),
        "elapsed_sec": float(elapsed_sec),
        "packets_per_sec": float(packet_count / elapsed_sec),
        "all_features_finite": True,
    }


def benchmark_inference_sla(
    models_dir: Path,
    flow_burst: int = 100,
    single_iterations: int = 100,
) -> dict[str, Any]:
    """Benchmark single-flow latency SLA (< 50ms p95) and batch throughput."""
    service = MultiModelInferenceService(models_dir, auto_load=False)
    service.load_models(strict=True)

    feature_names = get_feature_names()
    sample_flows = [
        FlowRecord(
            flow_id=f"TCP-10.0.0.1:{10000 + i}-10.0.0.2:443-{i}",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=10000 + i,
            dst_port=443,
            protocol="TCP",
            start_time=1000.0 + i,
            end_time=1001.0 + i,
            packet_count=8,
            features={feat: float(60.0 + idx + (i % 5)) for idx, feat in enumerate(feature_names)},
        )
        for i in range(max(1, flow_burst))
    ]

    # Warm-up
    _ = service.predict_flow(sample_flows[0])

    single_latencies_ms: list[float] = []
    for i in range(single_iterations):
        flow = sample_flows[i % len(sample_flows)]
        t0 = time.perf_counter()
        _ = service.predict_flow(flow)
        single_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    lat_arr = np.array(single_latencies_ms, dtype=float)
    p95_ms = float(np.percentile(lat_arr, 95))

    t_batch = time.perf_counter()
    _ = service.predict_flows(sample_flows)
    batch_elapsed_sec = max(time.perf_counter() - t_batch, 1e-9)

    return {
        "single_iterations": int(single_iterations),
        "single_flow_ms": {
            "mean": float(np.mean(lat_arr)),
            "p50": float(np.percentile(lat_arr, 50)),
            "p95": p95_ms,
            "p99": float(np.percentile(lat_arr, 99)),
            "max": float(np.max(lat_arr)),
        },
        "batch_size": int(len(sample_flows)),
        "batch_flows_per_sec": float(len(sample_flows) / batch_elapsed_sec),
        "sla_target_ms": 50.0,
        "sla_passed": bool(p95_ms < 50.0),
    }


def benchmark_e2e_backend_burst(models_dir: Path) -> dict[str, Any]:
    """Benchmark FastAPI + Replay PCAP + SQLite + WebSocket end-to-end burst."""
    with tempfile.TemporaryDirectory(prefix="netprism_bench_") as tmp_str:
        tmp_dir = Path(tmp_str)
        pcap_path = tmp_dir / "bench_demo.pcap"
        generate_demo_pcap(pcap_path, seed=42)

        db_path = tmp_dir / "bench.db"
        settings = Settings(
            _env_file=None,
            SQLITE_DB_PATH=db_path,
            MODEL_ARTIFACT_DIR=models_dir,
            CAPTURE_MODE="replay",
        )
        app = create_app(settings)

        streamed_ws = 0
        t0 = time.perf_counter()

        with TestClient(app) as client:
            with client.websocket_connect("/ws/flows") as ws:
                _ = ws.receive_json()  # initial status

                start_resp = client.post(
                    "/api/v1/capture/start",
                    json={
                        "mode": "replay",
                        "source_path": str(pcap_path),
                        "replay_delay_seconds": 0.0,
                    },
                )
                if start_resp.status_code != 200:
                    raise RuntimeError(f"Failed to start benchmark capture: {start_resp.text}")

                # Wait for replay to complete and all 5 profile flows to stream
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    cap_status = client.get("/api/v1/capture/status").json()
                    if not cap_status["is_running"] and cap_status["flows_emitted"] > 0:
                        expected_flows = int(cap_status["flows_emitted"])
                        while streamed_ws < expected_flows and time.time() < deadline:
                            msg = ws.receive_json()
                            if msg.get("type") == "flow_prediction":
                                streamed_ws += 1
                        break
                    time.sleep(0.02)

            stop_resp = client.post("/api/v1/capture/stop")
            stop_data = stop_resp.json()
            dropped_flows = int(stop_data.get("dropped_flows", 0))

            flows_resp = client.get("/api/v1/flows?limit=100&offset=0").json()
            stats_resp = client.get("/api/v1/stats").json()

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        persisted_db = int(flows_resp["total"])

        return {
            "flows_streamed_ws": int(streamed_ws),
            "flows_persisted_db": persisted_db,
            "stats_total_flows": int(stats_resp["total_flows"]),
            "dropped_flows": dropped_flows,
            "total_elapsed_ms": float(elapsed_ms),
            "db_matches_ws": bool(persisted_db == streamed_ws and persisted_db > 0),
        }


def run_system_benchmarks(
    models_dir: Path | str | None = None,
    report_path: Path | str | None = None,
    use_synthetic_models: bool = False,
    packet_count: int = 5000,
    flow_burst: int = 100,
) -> dict[str, Any]:
    """Run all 3 system benchmarks and optionally write JSON report."""
    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if use_synthetic_models:
            temp_ctx = tempfile.TemporaryDirectory(prefix="netprism_models_")
            resolved_models = _train_synthetic_models(Path(temp_ctx.name))
            model_source = "synthetic_temp"
        else:
            resolved_models = Path(models_dir or "artifacts/models")
            model_source = str(resolved_models)

        agg_res = benchmark_flow_aggregator(packet_count=packet_count)
        inf_res = benchmark_inference_sla(resolved_models, flow_burst=flow_burst)
        e2e_res = benchmark_e2e_backend_burst(resolved_models)

        report: dict[str, Any] = {
            "model_source": model_source,
            "flow_aggregator_throughput": agg_res,
            "inference_latency_sla": inf_res,
            "e2e_backend_burst": e2e_res,
        }

        if report_path is not None:
            out = Path(report_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)

        return report
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def _print_summary_table(report: dict[str, Any]) -> None:
    agg = report["flow_aggregator_throughput"]
    inf = report["inference_latency_sla"]
    lat = inf["single_flow_ms"]
    e2e = report["e2e_backend_burst"]

    lines = [
        "=== NetPrism System Benchmark Summary ===",
        f"Model Source          : {report['model_source']}",
        f"Aggregator Throughput : {agg['packets_per_sec']:.1f} pkt/s "
        f"({agg['packet_count']} pkts -> {agg['flows_emitted']} flows in "
        f"{agg['elapsed_sec']:.3f}s)",
        f"Single-Flow Latency   : p50={lat['p50']:.2f} ms | p95={lat['p95']:.2f} ms | "
        f"p99={lat['p99']:.2f} ms | SLA(<50ms)={'PASS' if inf['sla_passed'] else 'FAIL'}",
        f"Batch Inference       : {inf['batch_flows_per_sec']:.1f} flows/s (n={inf['batch_size']})",
        f"E2E Backend Burst     : WS={e2e['flows_streamed_ws']} | DB={e2e['flows_persisted_db']} | "
        f"Dropped={e2e['dropped_flows']} | Elapsed={e2e['total_elapsed_ms']:.1f} ms",
    ]
    print("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for system benchmarking."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    parser = argparse.ArgumentParser(description="Run NetPrism performance and E2E benchmarks.")
    parser.add_argument("--models-dir", type=Path, default=Path("artifacts/models"))
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("artifacts/reports/system_benchmark_report.json"),
    )
    parser.add_argument(
        "--use-synthetic-models",
        action="store_true",
        help="Train temporary 3-model bundles in a temp directory for benchmarking.",
    )
    parser.add_argument("--packet-count", type=int, default=5000)
    parser.add_argument("--flow-burst", type=int, default=100)
    args = parser.parse_args(argv)

    try:
        report = run_system_benchmarks(
            models_dir=args.models_dir,
            report_path=args.report,
            use_synthetic_models=args.use_synthetic_models,
            packet_count=args.packet_count,
            flow_burst=args.flow_burst,
        )
    except Exception as exc:
        logger.error("System benchmark failed: %s", exc)
        return 1

    _print_summary_table(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
