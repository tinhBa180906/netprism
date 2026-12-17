"""End-to-end tests for MultiModelInferenceService and CaptureEngine."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

from ai_core.anomaly import train_and_evaluate_anomaly
from ai_core.schemas.loader import get_feature_names
from ai_core.training import run_supervised_training
from backend.app.inference import InferenceResult, MultiModelInferenceService
from backend.app.inference.predictor import _synthesize_alert
from backend.app.sniffer import CaptureEngine, FlowRecord


@pytest.fixture()
def trained_models_dir(tmp_path: Path) -> Path:
    """Train lightweight real anonymity, behavior, and anomaly bundles in tmp_path."""
    rng = np.random.default_rng(42)
    feature_names = get_feature_names()
    data_dir = tmp_path / "processed"
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"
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

    _make_split(10).to_csv(data_dir / "train.csv", index=False, encoding="utf-8")
    _make_split(4).to_csv(data_dir / "val.csv", index=False, encoding="utf-8")
    _make_split(4).to_csv(data_dir / "test.csv", index=False, encoding="utf-8")

    run_supervised_training(
        data_dir=data_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        n_estimators=10,
        rf_max_depth=6,
        xgb_max_depth=3,
        random_state=42,
    )
    train_and_evaluate_anomaly(
        data_dir=data_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        n_estimators=10,
        random_state=42,
    )
    return models_dir


def _make_sample_flow(flow_id: str = "TCP-10.0.0.1:1000-10.0.0.2:443-1") -> FlowRecord:
    feature_names = get_feature_names()
    features = {feat: float(55.0 + idx) for idx, feat in enumerate(feature_names)}
    return FlowRecord(
        flow_id=flow_id,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=1000,
        dst_port=443,
        protocol="TCP",
        start_time=1000.0,
        end_time=1001.0,
        packet_count=6,
        features=features,
    )


def test_inference_service_load_predict_and_missing_graceful(
    trained_models_dir: Path,
    tmp_path: Path,
) -> None:
    """Verify bundle loading, graceful missing-model degradation, and JSON prediction."""
    # Missing models directory degrades gracefully
    empty_service = MultiModelInferenceService(tmp_path / "empty_models", auto_load=True)
    assert empty_service.is_ready is False
    empty_status = empty_service.get_status()
    assert set(empty_status["missing_models"]) == {"anonymity", "behavior", "anomaly"}
    with pytest.raises(RuntimeError, match="not ready"):
        empty_service.predict_flow(_make_sample_flow())

    # Valid models directory loads cleanly
    service = MultiModelInferenceService(trained_models_dir, auto_load=True)
    assert service.is_ready is True
    status = service.get_status()
    assert status["missing_models"] == []
    assert set(status["loaded_models"].keys()) == {"anonymity", "behavior", "anomaly"}

    # Empty batch returns []
    assert service.predict_flows([]) == []

    # Single & batch predictions produce valid JSON-serializable InferenceResult
    flow = _make_sample_flow()
    res = service.predict_flow(flow)
    assert isinstance(res, InferenceResult)
    assert res.inference_latency_ms > 0.0
    assert res.alert_level in {"normal", "suspicious", "high"}

    as_dict = res.to_dict()
    serialized = json.dumps(as_dict)
    assert "anonymity" in serialized
    assert "behavior" in serialized
    assert "anomaly" in serialized
    assert "alert_reasons" in serialized


def test_inference_service_schema_mismatch_raises(trained_models_dir: Path) -> None:
    """Verify tampered feature_names in a bundle raises ValueError on load."""
    anon_path = trained_models_dir / "anonymity_model.joblib"
    bundle = joblib.load(anon_path)
    bundle["feature_names"] = ["wrong_feature"]
    joblib.dump(bundle, anon_path)

    with pytest.raises(ValueError, match="feature_names do not match"):
        MultiModelInferenceService(trained_models_dir, auto_load=True)


def test_alert_synthesis_rules() -> None:
    """Verify alert synthesis combines anomaly severity and tunnel labels."""
    lvl, reasons = _synthesize_alert({"label": "normal"}, {"severity": "normal"})
    assert lvl == "normal"
    assert reasons == []

    lvl_vpn, reasons_vpn = _synthesize_alert({"label": "vpn"}, {"severity": "normal"})
    assert lvl_vpn == "suspicious"
    assert reasons_vpn == ["vpn_tunnel_detected"]

    lvl_tor, reasons_tor = _synthesize_alert({"label": "tor"}, {"severity": "suspicious"})
    assert lvl_tor == "suspicious"
    assert reasons_tor == ["elevated_anomaly_score", "tor_tunnel_detected"]

    lvl_high, reasons_high = _synthesize_alert({"label": "tor"}, {"severity": "high"})
    assert lvl_high == "high"
    assert reasons_high == ["high_anomaly_score", "tor_tunnel_detected"]


def test_pcap_replay_end_to_end(trained_models_dir: Path, tmp_path: Path) -> None:
    """Verify PCAP replay -> FlowAggregator -> MultiModelInferenceService E2E."""
    pcap_path = tmp_path / "sample.pcap"
    pkts = []
    # Flow 1: TCP bidirectional (4 packets)
    for i, (src, dst, sp, dp) in enumerate(
        [
            ("10.0.0.1", "10.0.0.2", 5000, 443),
            ("10.0.0.2", "10.0.0.1", 443, 5000),
            ("10.0.0.1", "10.0.0.2", 5000, 443),
            ("10.0.0.2", "10.0.0.1", 443, 5000),
        ]
    ):
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp) / (b"x" * 100)
        p.time = 1000.0 + i * 0.2
        pkts.append(p)

    # ARP noise (should be ignored)
    arp = Ether() / ARP()
    arp.time = 1000.5
    pkts.append(arp)

    # Flow 2: UDP bidirectional (2 packets)
    u1 = Ether() / IP(src="10.0.0.3", dst="8.8.8.8") / UDP(sport=6000, dport=53) / b"dnsq"
    u1.time = 1001.0
    u2 = Ether() / IP(src="8.8.8.8", dst="10.0.0.3") / UDP(sport=53, dport=6000) / b"dnsresp"
    u2.time = 1001.1
    pkts.extend([u1, u2])

    wrpcap(str(pcap_path), pkts)

    emitted_flows: list[FlowRecord] = []
    engine = CaptureEngine(
        on_flow=emitted_flows.append,
        mode="replay",
        source_path=pcap_path,
        min_packets=2,
    )
    engine.start()

    deadline = time.time() + 5.0
    while engine.is_running and time.time() < deadline:
        time.sleep(0.02)
    engine.stop()

    status = engine.get_status()
    assert status["is_running"] is False
    assert status["packets_processed"] == 6  # ARP ignored
    assert status["flows_emitted"] == 2
    assert status["last_error"] is None
    assert len(emitted_flows) == 2

    service = MultiModelInferenceService(trained_models_dir, auto_load=True)
    results = service.predict_flows(emitted_flows)
    assert len(results) == 2
    for res in results:
        assert json.dumps(res.to_dict())


def test_csv_replay_end_to_end(trained_models_dir: Path, tmp_path: Path) -> None:
    """Verify processed 18-feature CSV replay -> MultiModelInferenceService E2E."""
    feature_names = get_feature_names()
    csv_path = tmp_path / "replay.csv"
    rows = [
        {feat: float(60.0 + i + idx) for idx, feat in enumerate(feature_names)}
        for i in range(4)
    ]
    pd.DataFrame(rows).to_csv(csv_path, index=False, encoding="utf-8")

    emitted: list[FlowRecord] = []
    engine = CaptureEngine(on_flow=emitted.append, mode="replay", source_path=csv_path)
    engine.start()

    deadline = time.time() + 5.0
    while engine.is_running and time.time() < deadline:
        time.sleep(0.02)
    engine.stop()

    assert len(emitted) == 4
    service = MultiModelInferenceService(trained_models_dir, auto_load=True)
    results = service.predict_flows(emitted)
    assert len(results) == 4


def test_live_mode_npcap_error_handled_gracefully() -> None:
    """Verify Live mode catches Npcap/permission OSError cleanly without crashing."""
    emitted: list[FlowRecord] = []
    engine = CaptureEngine(on_flow=emitted.append, mode="live", interface="FakeIface")

    with patch(
        "backend.app.sniffer.capture_engine.sniff",
        side_effect=OSError("Npcap driver not found"),
    ):
        engine.start()
        deadline = time.time() + 3.0
        while engine.is_running and time.time() < deadline:
            time.sleep(0.02)
        engine.stop()

    status = engine.get_status()
    assert status["is_running"] is False
    assert status["last_error"] is not None
    assert "Npcap" in status["last_error"]


def test_replay_loop_stops_promptly(tmp_path: Path) -> None:
    """Verify replay_loop=True with replay_delay_seconds exits promptly on stop()."""
    feature_names = get_feature_names()
    csv_path = tmp_path / "loop.csv"
    pd.DataFrame([{feat: 10.0 for feat in feature_names}]).to_csv(csv_path, index=False)

    emitted: list[FlowRecord] = []
    engine = CaptureEngine(
        on_flow=emitted.append,
        mode="replay",
        source_path=csv_path,
        replay_delay_seconds=0.5,
        replay_loop=True,
    )
    engine.start()
    time.sleep(0.1)
    t0 = time.perf_counter()
    engine.stop(timeout=2.0)
    elapsed = time.perf_counter() - t0

    assert engine.is_running is False
    assert elapsed < 1.0
    assert len(emitted) >= 1
