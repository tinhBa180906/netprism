"""Integration tests for FastAPI REST API, SQLite persistence, and WebSocket stream."""

from __future__ import annotations

import shutil
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from ai_core.anomaly import train_and_evaluate_anomaly
from ai_core.schemas.loader import get_feature_names
from ai_core.training import run_supervised_training
from backend.app.core.config import Settings
from backend.app.main import create_app


def _train_temp_models(base_dir: Path) -> Path:
    """Train lightweight 3-model bundles into base_dir/models."""
    rng = np.random.default_rng(42)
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


def _build_temp_pcap(pcap_path: Path) -> Path:
    """Create a temporary PCAP with 3 bidirectional flows (2 TCP, 1 UDP)."""
    pkts = []
    # TCP flow 1
    for i, (src, dst, sp, dp) in enumerate(
        [
            ("10.0.0.1", "10.0.0.2", 5000, 443),
            ("10.0.0.2", "10.0.0.1", 443, 5000),
            ("10.0.0.1", "10.0.0.2", 5000, 443),
        ]
    ):
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp) / (b"a" * 120)
        p.time = 1000.0 + i * 0.1
        pkts.append(p)

    # TCP flow 2
    for i, (src, dst, sp, dp) in enumerate(
        [
            ("10.0.0.3", "10.0.0.4", 6000, 80),
            ("10.0.0.4", "10.0.0.3", 80, 6000),
        ]
    ):
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp) / (b"b" * 200)
        p.time = 1001.0 + i * 0.1
        pkts.append(p)

    # UDP flow 3
    u1 = Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=7000, dport=53) / b"q1"
    u1.time = 1002.0
    u2 = Ether() / IP(src="8.8.8.8", dst="10.0.0.5") / UDP(sport=53, dport=7000) / b"r1"
    u2.time = 1002.05
    pkts.extend([u1, u2])

    wrpcap(str(pcap_path), pkts)
    return pcap_path


@pytest.fixture()
def trained_models_dir(tmp_path: Path) -> Path:
    return _train_temp_models(tmp_path / "ml")


def _make_settings(tmp_path: Path, models_dir: Path) -> Settings:
    return Settings(
        _env_file=None,
        SQLITE_DB_PATH=tmp_path / "test_netprism.db",
        MODEL_ARTIFACT_DIR=models_dir,
        CAPTURE_MODE="replay",
    )


def test_health_missing_models_guard_and_reload(
    tmp_path: Path,
    trained_models_dir: Path,
) -> None:
    """Verify 503 guard when models are missing and reload activates service."""
    empty_models = tmp_path / "empty_models"
    empty_models.mkdir(parents=True, exist_ok=True)
    settings = _make_settings(tmp_path, empty_models)
    app = create_app(settings)

    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "ok"
        assert body["database_ok"] is True
        assert body["models"]["is_ready"] is False

        start_resp = client.post("/api/v1/capture/start", json={"mode": "replay"})
        assert start_resp.status_code == 503

        # Copy trained models into empty_models and reload
        for item in trained_models_dir.glob("*.joblib"):
            shutil.copy2(item, empty_models / item.name)

        reload_resp = client.post("/api/v1/models/reload")
        assert reload_resp.status_code == 200
        assert reload_resp.json()["is_ready"] is True


def test_realtime_pcap_replay_websocket_and_sqlite_e2e(
    tmp_path: Path,
    trained_models_dir: Path,
) -> None:
    """Verify Replay PCAP -> CaptureEngine -> Inference -> SQLite -> WebSocket & REST."""
    pcap_path = _build_temp_pcap(tmp_path / "traffic.pcap")
    settings = _make_settings(tmp_path, trained_models_dir)
    app = create_app(settings)

    with TestClient(app) as client:
        with client.websocket_connect("/ws/flows") as ws:
            init_msg = ws.receive_json()
            assert init_msg["type"] == "status"
            assert init_msg["data"]["is_running"] is False

            ws.send_text("ping")
            pong_msg = ws.receive_json()
            assert pong_msg == {"type": "pong"}

            start_resp = client.post(
                "/api/v1/capture/start",
                json={
                    "mode": "replay",
                    "source_path": str(pcap_path),
                    "replay_delay_seconds": 0.0,
                },
            )
            assert start_resp.status_code == 200

            predictions = []
            deadline = time.time() + 5.0
            while len(predictions) < 3 and time.time() < deadline:
                msg = ws.receive_json()
                if msg["type"] == "flow_prediction":
                    predictions.append(msg["data"])

            assert len(predictions) == 3
            for pred in predictions:
                assert "anonymity" in pred
                assert "behavior" in pred
                assert "anomaly" in pred
                assert pred["alert_level"] in {"normal", "suspicious", "high"}
                assert pred["inference_latency_ms"] > 0.0

            stop_resp = client.post("/api/v1/capture/stop")
            assert stop_resp.status_code == 200
            assert stop_resp.json()["is_running"] is False

        # Verify persisted records in SQLite via REST API
        flows_resp = client.get("/api/v1/flows?limit=10&offset=0")
        assert flows_resp.status_code == 200
        flows_data = flows_resp.json()
        assert flows_data["total"] == 3
        assert len(flows_data["items"]) == 3

        stats_resp = client.get("/api/v1/stats")
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        assert stats["total_flows"] == 3
        assert stats["total_bytes"] > 0.0
        assert stats["avg_inference_latency_ms"] > 0.0
        assert stats["protocol_distribution"]["TCP"] == 2
        assert stats["protocol_distribution"]["UDP"] == 1

        # Alerts endpoint only returns suspicious/high
        alerts_resp = client.get("/api/v1/alerts")
        assert alerts_resp.status_code == 200
        for item in alerts_resp.json()["items"]:
            assert item["alert_level"] in {"suspicious", "high"}

        # Filtering & pagination
        udp_resp = client.get("/api/v1/flows?protocol=udp")
        assert udp_resp.status_code == 200
        assert udp_resp.json()["total"] == 1

        search_resp = client.get("/api/v1/flows?search=8.8.8.8")
        assert search_resp.status_code == 200
        assert search_resp.json()["total"] == 1

        paged_resp = client.get("/api/v1/flows?limit=2&offset=1")
        assert paged_resp.status_code == 200
        assert len(paged_resp.json()["items"]) == 2

        # Clear flows
        del_resp = client.delete("/api/v1/flows")
        assert del_resp.status_code == 200
        assert del_resp.json()["deleted_count"] == 3
        assert client.get("/api/v1/flows").json()["total"] == 0


def test_csv_replay_and_error_conflicts(
    tmp_path: Path,
    trained_models_dir: Path,
) -> None:
    """Verify CSV replay via API, 400 on bad file, 409 on double start, and safe stop."""
    feature_names = get_feature_names()
    csv_path = tmp_path / "replay.csv"
    rows = [
        {feat: float(60.0 + i + idx) for idx, feat in enumerate(feature_names)}
        for i in range(2)
    ]
    pd.DataFrame(rows).to_csv(csv_path, index=False, encoding="utf-8")

    # Looped CSV for conflict test
    settings = _make_settings(tmp_path, trained_models_dir)
    app = create_app(settings)

    with TestClient(app) as client:
        # Stopping when already stopped is safe
        assert client.post("/api/v1/capture/stop").status_code == 200

        # Nonexistent replay path -> 400
        bad_resp = client.post(
            "/api/v1/capture/start",
            json={"mode": "replay", "source_path": str(tmp_path / "missing.pcap")},
        )
        assert bad_resp.status_code == 400

        # Start looped CSV replay -> 409 on second start
        start_resp = client.post(
            "/api/v1/capture/start",
            json={
                "mode": "replay",
                "source_path": str(csv_path),
                "replay_delay_seconds": 0.2,
                "replay_loop": True,
            },
        )
        assert start_resp.status_code == 200

        conflict_resp = client.post(
            "/api/v1/capture/start",
            json={"mode": "replay", "source_path": str(csv_path)},
        )
        assert conflict_resp.status_code == 409

        reload_conflict = client.post("/api/v1/models/reload")
        assert reload_conflict.status_code == 409

        deadline = time.time() + 3.0
        while client.get("/api/v1/flows").json()["total"] < 1 and time.time() < deadline:
            time.sleep(0.05)

        stop_resp = client.post("/api/v1/capture/stop")
        assert stop_resp.status_code == 200
        assert client.get("/api/v1/flows").json()["total"] >= 1
