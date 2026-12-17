"""Unsupervised anomaly and malicious traffic detection using Isolation Forest."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import seaborn as sns  # noqa: E402
from sklearn.ensemble import IsolationForest  # noqa: E402
from sklearn.pipeline import Pipeline  # noqa: E402
from sklearn.preprocessing import RobustScaler  # noqa: E402

from ai_core.schemas.loader import load_schema, normalize_column_name  # noqa: E402

logger = logging.getLogger("netprism.ai_core.anomaly")


def _to_native(obj: Any) -> Any:
    """Recursively convert NumPy types to native Python types for JSON serialization."""
    if isinstance(obj, dict):
        return {str(k): _to_native(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_native(v) for v in obj]
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    return obj


def validate_anomaly_dataframe(
    df: pd.DataFrame,
    feature_names: list[str],
    forbidden_columns: list[str],
    require_anonymity_label: bool = True,
    split_name: str = "dataset",
) -> pd.DataFrame:
    """Validate input contract (zero leakage, exact 18 features, zero NaN/Inf)."""
    forbidden_norm = {normalize_column_name(c) for c in forbidden_columns}
    present_forbidden = [
        col for col in df.columns if normalize_column_name(str(col)) in forbidden_norm
    ]
    if present_forbidden:
        raise ValueError(
            f"{split_name} contains forbidden leakage columns: {present_forbidden}"
        )

    missing_features = [feat for feat in feature_names if feat not in df.columns]
    if missing_features:
        raise ValueError(
            f"{split_name} is missing canonical features: {missing_features}"
        )

    x_df = df[feature_names].copy()
    try:
        x_df = x_df.astype("float64")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{split_name} contains non-numeric feature values: {exc}") from exc

    if not np.isfinite(x_df.to_numpy()).all():
        raise ValueError(f"{split_name} contains NaN or Inf values in feature columns.")

    if require_anonymity_label:
        if "anonymity_label" not in df.columns:
            raise ValueError(f"{split_name} is missing required column 'anonymity_label'.")
        if df["anonymity_label"].isna().any():
            raise ValueError(f"{split_name} contains NaN values in 'anonymity_label'.")

    return x_df


def compute_risk_score(
    raw_scores: np.ndarray | float,
    score_reference: dict[str, float],
) -> np.ndarray:
    """Map raw anomaly scores monotonically into [0.0, 1.0] using calibrated reference stats."""
    scores_arr = np.asarray(raw_scores, dtype=float)
    threshold_warning = float(score_reference["threshold_warning"])
    threshold_alert = float(score_reference["threshold_alert"])
    val_iqr = float(score_reference.get("val_iqr", 0.0))

    spread = max(threshold_alert - threshold_warning, val_iqr, 1e-4)
    scale = spread / 1.11

    # Anchored so threshold_warning -> ~0.65 and threshold_alert -> ~0.85
    z = 0.62 + (scores_arr - threshold_warning) / scale
    z_clipped = np.clip(z, -50.0, 50.0)
    risk = 1.0 / (1.0 + np.exp(-z_clipped))
    return np.clip(risk, 0.0, 1.0)


def _classify_severity(
    score: float,
    threshold_warning: float,
    threshold_alert: float,
) -> str:
    """Assign discrete severity tier from calibrated thresholds."""
    if score >= threshold_alert:
        return "high"
    if score >= threshold_warning:
        return "suspicious"
    return "normal"


def save_score_distribution_plot(
    test_scores: np.ndarray,
    anonymity_labels: pd.Series,
    threshold_warning: float,
    threshold_alert: float,
    output_path: Path | str,
) -> Path:
    """Save anomaly score distribution plot grouped by anonymity_label."""
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    plot_df = pd.DataFrame(
        {
            "anomaly_score": test_scores,
            "anonymity_label": anonymity_labels.astype(str).to_numpy(),
        }
    )

    fig, ax = plt.subplots(figsize=(9, 5))
    try:
        sns.histplot(
            data=plot_df,
            x="anomaly_score",
            hue="anonymity_label",
            kde=True,
            bins=30,
            stat="density",
            common_norm=False,
            ax=ax,
        )
        ax.axvline(
            threshold_warning,
            color="orange",
            linestyle="--",
            linewidth=1.8,
            label=f"Warning ({threshold_warning:.4f})",
        )
        ax.axvline(
            threshold_alert,
            color="red",
            linestyle="--",
            linewidth=1.8,
            label=f"Alert ({threshold_alert:.4f})",
        )
        ax.set_title("Test Anomaly Score Distribution by Anonymity Label")
        ax.set_xlabel("Anomaly Score (-decision_function; higher = more anomalous)")
        ax.set_ylabel("Density")
        ax.legend()
        fig.tight_layout()
        fig.savefig(out_path, dpi=150)
    finally:
        plt.close(fig)

    return out_path


def save_anomaly_bundle(bundle: dict[str, Any], path: Path | str) -> Path:
    """Persist an anomaly model bundle using joblib."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out_path, compress=3)
    return out_path


def load_anomaly_bundle(path: Path | str) -> dict[str, Any]:
    """Load and validate a serialized anomaly model bundle."""
    bundle_path = Path(path)
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Anomaly model bundle not found: {bundle_path}")

    bundle = joblib.load(bundle_path)
    required_keys = {
        "pipeline",
        "feature_names",
        "schema_version",
        "task_name",
        "algorithm",
        "threshold_warning",
        "threshold_alert",
        "warning_quantile",
        "alert_quantile",
        "score_reference",
        "trained_at_utc",
        "metrics",
    }
    missing = required_keys - set(bundle.keys())
    if missing:
        raise ValueError(f"Invalid anomaly bundle; missing keys: {sorted(missing)}")
    return bundle


def predict_anomaly_bundle(
    bundle: dict[str, Any],
    features_df: pd.DataFrame,
) -> list[dict[str, Any]]:
    """Run validated anomaly scoring using a serialized anomaly bundle."""
    feature_names: list[str] = bundle["feature_names"]
    missing = [feat for feat in feature_names if feat not in features_df.columns]
    if missing:
        raise ValueError(f"Input DataFrame is missing required features: {missing}")

    x_df = features_df[feature_names].copy()
    try:
        x_df = x_df.astype("float64")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Input features must be numeric: {exc}") from exc

    if not np.isfinite(x_df.to_numpy()).all():
        raise ValueError("Input features contain NaN or Inf values.")

    if len(x_df) == 0:
        return []

    pipeline: Pipeline = bundle["pipeline"]
    threshold_warning = float(bundle["threshold_warning"])
    threshold_alert = float(bundle["threshold_alert"])
    score_reference: dict[str, float] = bundle["score_reference"]

    raw_scores = -np.asarray(pipeline.decision_function(x_df), dtype=float)
    risk_scores = compute_risk_score(raw_scores, score_reference)

    results: list[dict[str, Any]] = []
    for raw_score, risk in zip(raw_scores, risk_scores, strict=True):
        score_val = float(raw_score)
        results.append(
            {
                "is_anomaly": bool(score_val >= threshold_alert),
                "severity": _classify_severity(score_val, threshold_warning, threshold_alert),
                "anomaly_score": score_val,
                "risk_score": float(risk),
                "threshold_warning": threshold_warning,
                "threshold_alert": threshold_alert,
            }
        )
    return results


def _evaluate_group_scores(
    scores: np.ndarray,
    threshold_warning: float,
    threshold_alert: float,
) -> dict[str, float | int]:
    """Compute flag rates and score percentiles for a slice of flows."""
    suspicious_mask = (scores >= threshold_warning) & (scores < threshold_alert)
    return {
        "count": int(len(scores)),
        "suspicious_rate": float(np.mean(suspicious_mask)),
        "high_alert_rate": float(np.mean(scores >= threshold_alert)),
        "mean_score": float(np.mean(scores)),
        "p95_score": float(np.quantile(scores, 0.95)),
        "p99_score": float(np.quantile(scores, 0.99)),
    }


def train_and_evaluate_anomaly(
    data_dir: Path | str,
    models_dir: Path | str,
    reports_dir: Path | str,
    n_estimators: int = 200,
    max_samples: str | int = "auto",
    warning_quantile: float = 0.95,
    alert_quantile: float = 0.99,
    random_state: int = 42,
    schema_path: Path | str | None = None,
) -> dict[str, Any]:
    """Train Isolation Forest on normal traffic, calibrate on val normal, evaluate on test."""
    if not (0.5 <= warning_quantile < alert_quantile < 1.0):
        raise ValueError(
            "Quantiles must satisfy 0.5 <= warning_quantile < alert_quantile < 1.0; "
            f"got warning_quantile={warning_quantile}, alert_quantile={alert_quantile}."
        )

    data_path = Path(data_dir)
    train_path = data_path / "train.csv"
    val_path = data_path / "val.csv"
    test_path = data_path / "test.csv"

    for split_path in (train_path, val_path, test_path):
        if not split_path.is_file():
            raise FileNotFoundError(f"Processed split file not found: {split_path}")

    train_df = pd.read_csv(train_path, encoding="utf-8")
    val_df = pd.read_csv(val_path, encoding="utf-8")
    test_df = pd.read_csv(test_path, encoding="utf-8")

    schema = load_schema(schema_path)
    feature_names = schema.get_feature_names()
    forbidden_cols = schema.get_forbidden_columns()

    x_train_all = validate_anomaly_dataframe(
        train_df, feature_names, forbidden_cols, require_anonymity_label=True, split_name="train"
    )
    x_val_all = validate_anomaly_dataframe(
        val_df, feature_names, forbidden_cols, require_anonymity_label=True, split_name="val"
    )
    x_test_all = validate_anomaly_dataframe(
        test_df, feature_names, forbidden_cols, require_anonymity_label=True, split_name="test"
    )

    train_normal_mask = train_df["anonymity_label"].astype(str) == "normal"
    if not train_normal_mask.any():
        raise ValueError("Training split contains zero rows with anonymity_label == 'normal'.")
    x_train_normal = x_train_all.loc[train_normal_mask]

    val_normal_mask = val_df["anonymity_label"].astype(str) == "normal"
    if not val_normal_mask.any():
        raise ValueError("Validation split contains zero rows with anonymity_label == 'normal'.")
    x_val_normal = x_val_all.loc[val_normal_mask]

    pipeline = Pipeline(
        steps=[
            ("scaler", RobustScaler()),
            (
                "detector",
                IsolationForest(
                    n_estimators=n_estimators,
                    max_samples=max_samples,
                    contamination="auto",
                    random_state=random_state,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    logger.info(
        "Fitting IsolationForest on %d normal training flows (n_estimators=%d)...",
        len(x_train_normal),
        n_estimators,
    )
    pipeline.fit(x_train_normal)

    val_normal_scores = -np.asarray(pipeline.decision_function(x_val_normal), dtype=float)
    threshold_warning = float(np.quantile(val_normal_scores, warning_quantile))
    threshold_alert = float(np.quantile(val_normal_scores, alert_quantile))

    score_reference: dict[str, float] = {
        "val_median": float(np.median(val_normal_scores)),
        "val_iqr": float(
            np.percentile(val_normal_scores, 75) - np.percentile(val_normal_scores, 25)
        ),
        "threshold_warning": threshold_warning,
        "threshold_alert": threshold_alert,
    }

    test_scores = -np.asarray(pipeline.decision_function(x_test_all), dtype=float)
    test_anon = test_df["anonymity_label"].astype(str)

    test_by_label: dict[str, dict[str, float | int]] = {}
    for label_val in sorted(test_anon.unique()):
        mask = (test_anon == label_val).to_numpy()
        test_by_label[label_val] = _evaluate_group_scores(
            test_scores[mask], threshold_warning, threshold_alert
        )

    normal_fpr = float(test_by_label.get("normal", {}).get("high_alert_rate", 0.0))

    dist_plot_path = save_score_distribution_plot(
        test_scores=test_scores,
        anonymity_labels=test_anon,
        threshold_warning=threshold_warning,
        threshold_alert=threshold_alert,
        output_path=Path(reports_dir) / "anomaly_score_distribution.png",
    )

    bundle = {
        "pipeline": pipeline,
        "feature_names": feature_names,
        "schema_version": schema.schema_version,
        "task_name": "anomaly",
        "algorithm": "isolation_forest",
        "threshold_warning": threshold_warning,
        "threshold_alert": threshold_alert,
        "warning_quantile": warning_quantile,
        "alert_quantile": alert_quantile,
        "score_reference": score_reference,
        "trained_at_utc": datetime.now(UTC).isoformat(),
        "metrics": {
            "threshold_warning": threshold_warning,
            "threshold_alert": threshold_alert,
            "test_normal_false_positive_rate": normal_fpr,
        },
    }
    model_path = save_anomaly_bundle(bundle, Path(models_dir) / "anomaly_model.joblib")

    report = _to_native(
        {
            "schema_version": schema.schema_version,
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "data_dir": str(data_path),
            "model_path": str(model_path),
            "distribution_plot_path": str(dist_plot_path),
            "sample_counts": {
                "train_normal": int(len(x_train_normal)),
                "val_normal": int(len(x_val_normal)),
                "test_total": int(len(x_test_all)),
                "test_by_anonymity_label": {
                    k: int(v) for k, v in test_anon.value_counts().items()
                },
            },
            "hyperparameters": {
                "n_estimators": n_estimators,
                "max_samples": max_samples,
                "random_state": random_state,
            },
            "calibration": {
                "warning_quantile": warning_quantile,
                "alert_quantile": alert_quantile,
                "threshold_warning": threshold_warning,
                "threshold_alert": threshold_alert,
                "score_reference": score_reference,
            },
            "test_evaluation": {
                "overall": _evaluate_group_scores(
                    test_scores, threshold_warning, threshold_alert
                ),
                "by_anonymity_label": test_by_label,
            },
        }
    )

    reports_path = Path(reports_dir)
    reports_path.mkdir(parents=True, exist_ok=True)
    report_file = reports_path / "anomaly_training_report.json"
    with report_file.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    return report
