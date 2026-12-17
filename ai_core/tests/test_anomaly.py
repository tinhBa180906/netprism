"""Unit and integration tests for unsupervised Isolation Forest anomaly detection."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from ai_core.anomaly import (
    compute_risk_score,
    load_anomaly_bundle,
    predict_anomaly_bundle,
    train_and_evaluate_anomaly,
    validate_anomaly_dataframe,
)
from ai_core.schemas.loader import get_feature_names
from ai_core.scripts.train_anomaly import main as cli_main


def _generate_normal_flows(n_rows: int, rng: np.random.Generator) -> pd.DataFrame:
    """Generate realistic normal bidirectional flow features."""
    rows: list[dict[str, object]] = []
    for _ in range(n_rows):
        fwd_pkts = int(rng.integers(5, 25))
        bwd_pkts = int(rng.integers(4, 22))
        fwd_mean = float(rng.normal(350.0, 40.0))
        bwd_mean = float(rng.normal(450.0, 50.0))
        fwd_bytes = int(max(100.0, fwd_pkts * fwd_mean))
        bwd_bytes = int(max(100.0, bwd_pkts * bwd_mean))
        duration_us = float(rng.uniform(100_000.0, 800_000.0))
        total_bytes = fwd_bytes + bwd_bytes
        total_pkts = fwd_pkts + bwd_pkts

        rows.append(
            {
                "flow_duration": duration_us,
                "total_fwd_packets": fwd_pkts,
                "total_bwd_packets": bwd_pkts,
                "total_fwd_bytes": fwd_bytes,
                "total_bwd_bytes": bwd_bytes,
                "fwd_pkt_len_max": fwd_mean + 150.0,
                "fwd_pkt_len_mean": fwd_mean,
                "bwd_pkt_len_max": bwd_mean + 200.0,
                "bwd_pkt_len_mean": bwd_mean,
                "pkt_len_min": 54.0,
                "pkt_len_max": max(fwd_mean + 150.0, bwd_mean + 200.0),
                "pkt_len_mean": float((fwd_mean + bwd_mean) / 2.0),
                "pkt_len_std": float(rng.uniform(40.0, 80.0)),
                "flow_bytes_per_sec": total_bytes / (duration_us / 1_000_000.0),
                "flow_packets_per_sec": total_pkts / (duration_us / 1_000_000.0),
                "flow_iat_mean": duration_us / max(1, total_pkts - 1),
                "flow_iat_std": float(rng.uniform(5_000.0, 20_000.0)),
                "down_up_ratio": bwd_pkts / max(1, fwd_pkts),
                "anonymity_label": "normal",
            }
        )
    return pd.DataFrame(rows)


def _generate_tunnel_flows(n_rows: int, label: str, rng: np.random.Generator) -> pd.DataFrame:
    """Generate distinct VPN/Tor-like tunnel flows."""
    df = _generate_normal_flows(n_rows, rng)
    df["flow_duration"] = df["flow_duration"] * 2.5
    df["pkt_len_mean"] = df["pkt_len_mean"] * 1.4
    df["anonymity_label"] = label
    return df


def _build_synthetic_splits(data_dir: Path, seed: int = 42) -> Path:
    """Create deterministic train/val/test CSVs with normal, vpn, and tor flows."""
    rng = np.random.default_rng(seed)
    data_dir.mkdir(parents=True, exist_ok=True)

    train_df = pd.concat(
        [
            _generate_normal_flows(160, rng),
            _generate_tunnel_flows(40, "vpn", rng),
            _generate_tunnel_flows(40, "tor", rng),
        ],
        ignore_index=True,
    )
    val_df = pd.concat(
        [
            _generate_normal_flows(100, rng),
            _generate_tunnel_flows(20, "vpn", rng),
            _generate_tunnel_flows(20, "tor", rng),
        ],
        ignore_index=True,
    )
    test_df = pd.concat(
        [
            _generate_normal_flows(100, rng),
            _generate_tunnel_flows(25, "vpn", rng),
            _generate_tunnel_flows(25, "tor", rng),
        ],
        ignore_index=True,
    )

    train_df.to_csv(data_dir / "train.csv", index=False, encoding="utf-8")
    val_df.to_csv(data_dir / "val.csv", index=False, encoding="utf-8")
    test_df.to_csv(data_dir / "test.csv", index=False, encoding="utf-8")
    return data_dir


def test_validate_anomaly_rejects_leakage_and_missing(tmp_path: Path) -> None:
    """Verify validation rejects leakage columns and missing canonical features."""
    data_dir = _build_synthetic_splits(tmp_path / "processed")
    train_df = pd.read_csv(data_dir / "train.csv")
    feature_names = get_feature_names()

    leaky = train_df.copy()
    leaky["Dst IP"] = "8.8.8.8"
    with pytest.raises(ValueError, match="forbidden leakage columns"):
        validate_anomaly_dataframe(leaky, feature_names, ["Dst IP"], split_name="train")

    missing = train_df.drop(columns=[feature_names[0]])
    with pytest.raises(ValueError, match="missing canonical features"):
        validate_anomaly_dataframe(missing, feature_names, ["Dst IP"], split_name="train")


def test_invalid_quantiles_raise(tmp_path: Path) -> None:
    """Verify invalid warning/alert quantile pairs raise ValueError."""
    data_dir = _build_synthetic_splits(tmp_path / "processed")
    with pytest.raises(ValueError, match="Quantiles must satisfy"):
        train_and_evaluate_anomaly(
            data_dir=data_dir,
            models_dir=tmp_path / "models",
            reports_dir=tmp_path / "reports",
            warning_quantile=0.99,
            alert_quantile=0.95,
        )


def test_anomaly_training_calibration_and_attack_stress(tmp_path: Path) -> None:
    """Verify normal calibration, shuffled prediction, and DDoS/PortScan detection."""
    data_dir = _build_synthetic_splits(tmp_path / "processed")
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"

    report = train_and_evaluate_anomaly(
        data_dir=data_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        n_estimators=50,
        random_state=42,
    )

    assert report["sample_counts"]["train_normal"] == 160
    assert report["sample_counts"]["val_normal"] == 100

    cal = report["calibration"]
    assert cal["threshold_warning"] <= cal["threshold_alert"]

    normal_fpr = report["test_evaluation"]["by_anonymity_label"]["normal"]["high_alert_rate"]
    assert normal_fpr <= 0.10

    bundle_path = Path(report["model_path"])
    assert bundle_path.is_file()
    assert Path(report["distribution_plot_path"]).is_file()
    assert (reports_dir / "anomaly_training_report.json").is_file()

    bundle = load_anomaly_bundle(bundle_path)
    feature_names = get_feature_names()
    assert bundle["feature_names"] == feature_names
    assert bundle["algorithm"] == "isolation_forest"

    # Typical normal flows
    test_df = pd.read_csv(data_dir / "test.csv")
    normal_sample = test_df[test_df["anonymity_label"] == "normal"][feature_names].iloc[:5]
    normal_preds = predict_anomaly_bundle(bundle, normal_sample)
    avg_normal_risk = float(np.mean([p["risk_score"] for p in normal_preds]))

    # Shuffled columns must produce identical predictions
    shuffled_sample = normal_sample[list(reversed(feature_names))]
    shuffled_preds = predict_anomaly_bundle(bundle, shuffled_sample)
    assert shuffled_preds == normal_preds

    # Synthetic Attack Stress Test: DDoS burst & PortScan burst
    ddos_attack = {
        "flow_duration": 5_000.0,
        "total_fwd_packets": 15_000,
        "total_bwd_packets": 2,
        "total_fwd_bytes": 18_000_000,
        "total_bwd_bytes": 120,
        "fwd_pkt_len_max": 1500.0,
        "fwd_pkt_len_mean": 1200.0,
        "bwd_pkt_len_max": 60.0,
        "bwd_pkt_len_mean": 60.0,
        "pkt_len_min": 60.0,
        "pkt_len_max": 1500.0,
        "pkt_len_mean": 1199.0,
        "pkt_len_std": 250.0,
        "flow_bytes_per_sec": 3_600_024_000.0,
        "flow_packets_per_sec": 3_000_400.0,
        "flow_iat_mean": 0.33,
        "flow_iat_std": 0.1,
        "down_up_ratio": 0.0001,
    }
    portscan_attack = {
        "flow_duration": 2_000.0,
        "total_fwd_packets": 2_500,
        "total_bwd_packets": 0,
        "total_fwd_bytes": 100_000,
        "total_bwd_bytes": 0,
        "fwd_pkt_len_max": 40.0,
        "fwd_pkt_len_mean": 40.0,
        "bwd_pkt_len_max": 0.0,
        "bwd_pkt_len_mean": 0.0,
        "pkt_len_min": 40.0,
        "pkt_len_max": 40.0,
        "pkt_len_mean": 40.0,
        "pkt_len_std": 0.0,
        "flow_bytes_per_sec": 50_000_000.0,
        "flow_packets_per_sec": 1_250_000.0,
        "flow_iat_mean": 0.8,
        "flow_iat_std": 0.2,
        "down_up_ratio": 0.0,
    }

    attack_df = pd.DataFrame([ddos_attack, portscan_attack])
    attack_preds = predict_anomaly_bundle(bundle, attack_df)
    assert len(attack_preds) == 2

    for pred in attack_preds:
        assert pred["is_anomaly"] is True
        assert pred["severity"] == "high"
        assert 0.8 <= pred["risk_score"] <= 1.0
        assert pred["risk_score"] > avg_normal_risk


def test_compute_risk_score_bounds_on_extremes() -> None:
    """Verify compute_risk_score stays strictly in [0.0, 1.0] for extreme inputs."""
    ref = {
        "val_median": -0.1,
        "val_iqr": 0.0,
        "threshold_warning": 0.0,
        "threshold_alert": 0.0,
    }
    risks = compute_risk_score(np.array([-1e9, 0.0, 1e9]), ref)
    assert np.all(np.isfinite(risks))
    assert np.all((risks >= 0.0) & (risks <= 1.0))


def test_cli_end_to_end_and_missing_data(tmp_path: Path) -> None:
    """Verify CLI creates artifacts and exits non-zero cleanly on missing data."""
    data_dir = _build_synthetic_splits(tmp_path / "processed")
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"

    exit_code = cli_main(
        [
            "--data-dir",
            str(data_dir),
            "--models-dir",
            str(models_dir),
            "--reports-dir",
            str(reports_dir),
            "--n-estimators",
            "50",
        ]
    )
    assert exit_code == 0
    assert (models_dir / "anomaly_model.joblib").is_file()
    assert (reports_dir / "anomaly_training_report.json").is_file()
    assert (reports_dir / "anomaly_score_distribution.png").is_file()

    report_data = json.loads(
        (reports_dir / "anomaly_training_report.json").read_text(encoding="utf-8")
    )
    assert report_data["schema_version"] == "1.0.0"

    proc = subprocess.run(
        [
            sys.executable,
            "ai_core/scripts/train_anomaly.py",
            "--data-dir",
            str(tmp_path / "nonexistent"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "Processed dataset file(s) missing" in proc.stdout or (
        "Processed dataset file(s) missing" in proc.stderr
    )
