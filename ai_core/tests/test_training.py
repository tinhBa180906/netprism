"""Unit and integration tests for supervised multi-model training and bundling."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from ai_core.schemas.loader import get_feature_names
from ai_core.scripts.train_supervised import main as cli_main
from ai_core.training import (
    load_model_bundle,
    predict_bundle,
    run_supervised_training,
    validate_split_dataframe,
)

ANONYMITY_CLASSES = ["normal", "vpn", "tor"]
BEHAVIOR_CLASSES = [
    "audio_streaming",
    "browsing",
    "chat",
    "email",
    "file_transfer",
    "p2p",
    "video_streaming",
    "voip",
]


def _build_synthetic_splits(data_dir: Path, seed: int = 42) -> Path:
    """Create fast, imbalanced synthetic train/val/test CSVs in data_dir."""
    rng = np.random.default_rng(seed)
    feature_names = get_feature_names()
    data_dir.mkdir(parents=True, exist_ok=True)

    def _make_df(samples_per_behavior: list[int]) -> pd.DataFrame:
        rows: list[dict[str, object]] = []
        for b_idx, count in enumerate(samples_per_behavior):
            behav = BEHAVIOR_CLASSES[b_idx]
            for i in range(count):
                a_idx = i % len(ANONYMITY_CLASSES)
                anon = ANONYMITY_CLASSES[a_idx]
                row: dict[str, object] = {}
                for f_idx, feat in enumerate(feature_names):
                    signal = (b_idx + 1) * 10.0 + (a_idx + 1) * 5.0 + (f_idx * 0.5)
                    row[feat] = float(max(0.0, signal + rng.normal(0.0, 0.5)))
                row["anonymity_label"] = anon
                row["behavior_label"] = behav
                rows.append(row)
        return pd.DataFrame(rows)

    # Imbalanced counts across the 8 behavior classes
    train_df = _make_df([30, 24, 18, 12, 18, 12, 24, 18])
    val_df = _make_df([9, 6, 6, 3, 6, 3, 6, 6])
    test_df = _make_df([9, 6, 6, 3, 6, 3, 6, 6])

    train_df.to_csv(data_dir / "train.csv", index=False, encoding="utf-8")
    val_df.to_csv(data_dir / "val.csv", index=False, encoding="utf-8")
    test_df.to_csv(data_dir / "test.csv", index=False, encoding="utf-8")
    return data_dir


def test_validate_split_rejects_leakage_and_missing_features(tmp_path: Path) -> None:
    """Verify validation catches forbidden leakage columns and missing features."""
    data_dir = _build_synthetic_splits(tmp_path / "processed")
    train_df = pd.read_csv(data_dir / "train.csv")
    feature_names = get_feature_names()

    # Leakage column present
    leaky_df = train_df.copy()
    leaky_df["Src IP"] = "192.168.1.1"
    with pytest.raises(ValueError, match="forbidden leakage columns"):
        validate_split_dataframe(
            leaky_df,
            target_column="anonymity_label",
            feature_names=feature_names,
            forbidden_columns=["Src IP"],
            split_name="train",
        )

    # Missing canonical feature
    incomplete_df = train_df.drop(columns=[feature_names[0]])
    with pytest.raises(ValueError, match="missing canonical features"):
        validate_split_dataframe(
            incomplete_df,
            target_column="anonymity_label",
            feature_names=feature_names,
            forbidden_columns=["Src IP"],
            split_name="train",
        )


def test_supervised_training_and_bundle_prediction(tmp_path: Path) -> None:
    """Verify candidate comparison, val selection, artifact bundles, and shuffled prediction."""
    data_dir = _build_synthetic_splits(tmp_path / "processed")
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"

    report = run_supervised_training(
        data_dir=data_dir,
        models_dir=models_dir,
        reports_dir=reports_dir,
        n_estimators=15,
        rf_max_depth=10,
        xgb_max_depth=4,
        random_state=42,
    )

    assert set(report["tasks"].keys()) == {"anonymity", "behavior"}

    test_df = pd.read_csv(data_dir / "test.csv")
    feature_names = get_feature_names()
    shuffled_features = test_df[list(reversed(feature_names))].iloc[:5].copy()

    required_bundle_keys = {
        "model",
        "label_encoder",
        "classes",
        "feature_names",
        "schema_version",
        "task_name",
        "target_column",
        "algorithm",
        "trained_at_utc",
        "metrics",
    }

    for task_name in ("anonymity", "behavior"):
        task_report = report["tasks"][task_name]
        assert set(task_report["candidate_val_metrics"].keys()) == {"random_forest", "xgboost"}

        # Winner must match highest validation Macro-F1
        rf_val_f1 = task_report["candidate_val_metrics"]["random_forest"]["f1_macro"]
        xgb_val_f1 = task_report["candidate_val_metrics"]["xgboost"]["f1_macro"]
        winner = task_report["winning_algorithm"]
        if rf_val_f1 > xgb_val_f1:
            assert winner == "random_forest"
        elif xgb_val_f1 > rf_val_f1:
            assert winner == "xgboost"

        assert len(task_report["feature_importances"]) == 18
        assert Path(task_report["confusion_matrix_path"]).is_file()

        bundle_path = Path(task_report["model_path"])
        assert bundle_path.is_file()
        bundle = load_model_bundle(bundle_path)
        assert required_bundle_keys.issubset(set(bundle.keys()))
        assert bundle["feature_names"] == feature_names
        assert bundle["task_name"] == task_name

        # Predict on shuffled columns
        preds = predict_bundle(bundle, shuffled_features)
        assert len(preds) == 5
        for pred in preds:
            assert pred["label"] in bundle["classes"]
            assert 0.0 <= pred["confidence"] <= 1.0
            assert pytest.approx(sum(pred["probabilities"].values()), abs=1e-5) == 1.0

    report_json = reports_dir / "supervised_training_report.json"
    assert report_json.is_file()
    loaded_report = json.loads(report_json.read_text(encoding="utf-8"))
    assert loaded_report["schema_version"] == "1.0.0"


def test_cli_end_to_end_and_missing_data(tmp_path: Path) -> None:
    """Verify CLI succeeds on valid splits and exits non-zero cleanly when data is missing."""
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
            "15",
        ]
    )
    assert exit_code == 0
    assert (models_dir / "anonymity_model.joblib").is_file()
    assert (models_dir / "behavior_model.joblib").is_file()
    assert (reports_dir / "supervised_training_report.json").is_file()
    assert (reports_dir / "anonymity_confusion_matrix.png").is_file()
    assert (reports_dir / "behavior_confusion_matrix.png").is_file()

    # Missing data directory returns non-zero without raw traceback
    proc = subprocess.run(
        [
            sys.executable,
            "ai_core/scripts/train_supervised.py",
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
