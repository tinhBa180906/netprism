"""Supervised multi-model training, validation selection, and joblib bundling."""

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
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import LabelEncoder  # noqa: E402
from sklearn.utils.class_weight import compute_sample_weight  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

from ai_core.schemas.loader import load_schema, normalize_column_name  # noqa: E402

logger = logging.getLogger("netprism.ai_core.training")

TASK_CONFIGS: dict[str, dict[str, str]] = {
    "anonymity": {
        "target_column": "anonymity_label",
        "model_filename": "anonymity_model.joblib",
        "cm_filename": "anonymity_confusion_matrix.png",
    },
    "behavior": {
        "target_column": "behavior_label",
        "model_filename": "behavior_model.joblib",
        "cm_filename": "behavior_confusion_matrix.png",
    },
}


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


def validate_split_dataframe(
    df: pd.DataFrame,
    target_column: str,
    feature_names: list[str],
    forbidden_columns: list[str],
    split_name: str = "dataset",
) -> tuple[pd.DataFrame, pd.Series]:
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

    if target_column not in df.columns:
        raise ValueError(f"{split_name} is missing target column '{target_column}'.")

    x_df = df[feature_names].copy()
    try:
        x_df = x_df.astype("float64")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{split_name} contains non-numeric feature values: {exc}") from exc

    arr = x_df.to_numpy()
    if not np.isfinite(arr).all():
        raise ValueError(f"{split_name} contains NaN or Inf values in feature columns.")

    y_series = df[target_column].copy()
    if y_series.isna().any():
        raise ValueError(f"{split_name} contains NaN values in target column '{target_column}'.")

    return x_df, y_series.astype(str)


def _compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> dict[str, float]:
    """Compute core multi-class evaluation metrics."""
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "f1_macro": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "f1_weighted": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "precision_macro": float(
            precision_score(y_true, y_pred, average="macro", zero_division=0)
        ),
        "recall_macro": float(recall_score(y_true, y_pred, average="macro", zero_division=0)),
    }


def _build_candidates(
    n_classes: int,
    n_estimators: int,
    rf_max_depth: int | None,
    xgb_max_depth: int,
    random_state: int,
) -> dict[str, Any]:
    """Instantiate candidate estimators for a supervised task."""
    rf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=rf_max_depth,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )

    if n_classes > 2:
        objective = "multi:softprob"
        eval_metric = "mlogloss"
    else:
        objective = "binary:logistic"
        eval_metric = "logloss"

    xgb = XGBClassifier(
        n_estimators=n_estimators,
        max_depth=xgb_max_depth,
        learning_rate=0.1,
        objective=objective,
        eval_metric=eval_metric,
        tree_method="hist",
        random_state=random_state,
        n_jobs=-1,
    )

    return {
        "random_forest": rf,
        "xgboost": xgb,
    }


def save_confusion_matrix_plot(
    cm: np.ndarray,
    class_names: list[str],
    title: str,
    output_path: Path | str,
) -> Path:
    """Render and save an annotated confusion matrix heatmap without GUI blocking."""
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fig_size = max(6.0, len(class_names) * 0.9)
    fig, ax = plt.subplots(figsize=(fig_size, fig_size * 0.85))
    try:
        sns.heatmap(
            cm,
            annot=True,
            fmt="d",
            cmap="Blues",
            xticklabels=class_names,
            yticklabels=class_names,
            ax=ax,
        )
        ax.set_xlabel("Predicted")
        ax.set_ylabel("True")
        ax.set_title(title)
        fig.tight_layout()
        fig.savefig(out_path, dpi=150)
    finally:
        plt.close(fig)

    return out_path


def save_model_bundle(bundle: dict[str, Any], path: Path | str) -> Path:
    """Persist a self-contained model bundle using joblib."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out_path, compress=3)
    return out_path


def load_model_bundle(path: Path | str) -> dict[str, Any]:
    """Load and validate a serialized model bundle."""
    bundle_path = Path(path)
    if not bundle_path.is_file():
        raise FileNotFoundError(f"Model bundle not found: {bundle_path}")

    bundle = joblib.load(bundle_path)
    required_keys = {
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
    missing_keys = required_keys - set(bundle.keys())
    if missing_keys:
        raise ValueError(f"Invalid model bundle; missing keys: {sorted(missing_keys)}")
    return bundle


def predict_bundle(bundle: dict[str, Any], features_df: pd.DataFrame) -> list[dict[str, Any]]:
    """Run validated inference using a model bundle, reordering columns to exact contract."""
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

    model = bundle["model"]
    classes: list[str] = bundle["classes"]
    probs = np.asarray(model.predict_proba(x_df), dtype=float)
    if probs.ndim == 1:
        probs = np.column_stack([1.0 - probs, probs])

    results: list[dict[str, Any]] = []
    for row_probs in probs:
        pred_idx = int(np.argmax(row_probs))
        results.append(
            {
                "label": classes[pred_idx],
                "confidence": float(row_probs[pred_idx]),
                "probabilities": {
                    classes[i]: float(row_probs[i]) for i in range(len(classes))
                },
            }
        )
    return results


def train_and_evaluate_task(
    task_name: str,
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    models_dir: Path | str,
    reports_dir: Path | str,
    n_estimators: int = 200,
    rf_max_depth: int | None = 20,
    xgb_max_depth: int = 6,
    random_state: int = 42,
    schema_path: Path | str | None = None,
) -> dict[str, Any]:
    """Train candidates for one task, select by val Macro-F1, evaluate on test, and save."""
    if task_name not in TASK_CONFIGS:
        raise ValueError(f"Unsupported task '{task_name}'. Expected one of {list(TASK_CONFIGS)}.")

    task_cfg = TASK_CONFIGS[task_name]
    target_column = task_cfg["target_column"]

    schema = load_schema(schema_path)
    feature_names = schema.get_feature_names()
    forbidden_cols = schema.get_forbidden_columns()

    x_train, y_train = validate_split_dataframe(
        train_df, target_column, feature_names, forbidden_cols, split_name="train"
    )
    x_val, y_val = validate_split_dataframe(
        val_df, target_column, feature_names, forbidden_cols, split_name="val"
    )
    x_test, y_test = validate_split_dataframe(
        test_df, target_column, feature_names, forbidden_cols, split_name="test"
    )

    le = LabelEncoder()
    y_train_enc = le.fit_transform(y_train)
    known_classes = set(le.classes_)

    unseen_val = set(y_val.unique()) - known_classes
    if unseen_val:
        raise ValueError(
            f"Validation split contains unseen '{target_column}' classes: {unseen_val}"
        )

    unseen_test = set(y_test.unique()) - known_classes
    if unseen_test:
        raise ValueError(f"Test split contains unseen '{target_column}' classes: {unseen_test}")

    y_val_enc = le.transform(y_val)
    y_test_enc = le.transform(y_test)
    classes = [str(c) for c in le.classes_]

    candidates = _build_candidates(
        n_classes=len(classes),
        n_estimators=n_estimators,
        rf_max_depth=rf_max_depth,
        xgb_max_depth=xgb_max_depth,
        random_state=random_state,
    )

    sample_weights = compute_sample_weight(class_weight="balanced", y=y_train_enc)
    candidate_val_metrics: dict[str, dict[str, float]] = {}
    fitted_models: dict[str, Any] = {}

    for algo_name, estimator in candidates.items():
        logger.info("Training %s candidate for task '%s'...", algo_name, task_name)
        if algo_name == "xgboost":
            estimator.fit(x_train, y_train_enc, sample_weight=sample_weights)
        else:
            estimator.fit(x_train, y_train_enc)

        val_pred = estimator.predict(x_val)
        metrics = _compute_classification_metrics(y_val_enc, val_pred)
        candidate_val_metrics[algo_name] = metrics
        fitted_models[algo_name] = estimator
        logger.info(
            "Task '%s' | %s val_f1_macro=%.4f val_accuracy=%.4f",
            task_name,
            algo_name,
            metrics["f1_macro"],
            metrics["accuracy"],
        )

    # Select winner strictly by Validation Macro-F1 (deterministic tie-breaker)
    winning_algo = max(
        candidate_val_metrics.keys(),
        key=lambda algo: (
            candidate_val_metrics[algo]["f1_macro"],
            candidate_val_metrics[algo]["f1_weighted"],
            1 if algo == "random_forest" else 0,
        ),
    )
    winning_model = fitted_models[winning_algo]
    val_winner_metrics = candidate_val_metrics[winning_algo]

    # Single unbiased evaluation on test split
    test_pred = winning_model.predict(x_test)
    test_metrics = _compute_classification_metrics(y_test_enc, test_pred)

    report_dict = classification_report(
        y_test_enc,
        test_pred,
        labels=list(range(len(classes))),
        target_names=classes,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(y_test_enc, test_pred, labels=list(range(len(classes))))

    raw_importances = getattr(winning_model, "feature_importances_", None)
    feature_importances: list[dict[str, Any]] = []
    if raw_importances is not None:
        pairs = sorted(
            zip(feature_names, raw_importances, strict=True),
            key=lambda item: float(item[1]),
            reverse=True,
        )
        feature_importances = [
            {"feature": name, "importance": float(imp)} for name, imp in pairs
        ]

    cm_path = save_confusion_matrix_plot(
        cm=cm,
        class_names=classes,
        title=f"{task_name.title()} Confusion Matrix ({winning_algo})",
        output_path=Path(reports_dir) / task_cfg["cm_filename"],
    )

    bundle = {
        "model": winning_model,
        "label_encoder": le,
        "classes": classes,
        "feature_names": feature_names,
        "schema_version": schema.schema_version,
        "task_name": task_name,
        "target_column": target_column,
        "algorithm": winning_algo,
        "trained_at_utc": datetime.now(UTC).isoformat(),
        "metrics": {
            "val_f1_macro": val_winner_metrics["f1_macro"],
            "test_f1_macro": test_metrics["f1_macro"],
            "test_accuracy": test_metrics["accuracy"],
            "test_f1_weighted": test_metrics["f1_weighted"],
        },
    }
    model_path = save_model_bundle(bundle, Path(models_dir) / task_cfg["model_filename"])

    return _to_native(
        {
            "task_name": task_name,
            "target_column": target_column,
            "winning_algorithm": winning_algo,
            "model_path": str(model_path),
            "confusion_matrix_path": str(cm_path),
            "classes": classes,
            "candidate_val_metrics": candidate_val_metrics,
            "test_metrics": test_metrics,
            "classification_report": report_dict,
            "confusion_matrix": {
                "labels": classes,
                "matrix": cm.tolist(),
            },
            "feature_importances": feature_importances,
        }
    )


def run_supervised_training(
    data_dir: Path | str,
    models_dir: Path | str,
    reports_dir: Path | str,
    tasks: list[str] | None = None,
    n_estimators: int = 200,
    rf_max_depth: int | None = 20,
    xgb_max_depth: int = 6,
    random_state: int = 42,
    schema_path: Path | str | None = None,
) -> dict[str, Any]:
    """Load processed splits, train selected supervised tasks, and write training report."""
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

    selected_tasks = tasks if tasks is not None else ["anonymity", "behavior"]
    schema = load_schema(schema_path)

    task_reports: dict[str, Any] = {}
    for task_name in selected_tasks:
        task_reports[task_name] = train_and_evaluate_task(
            task_name=task_name,
            train_df=train_df,
            val_df=val_df,
            test_df=test_df,
            models_dir=models_dir,
            reports_dir=reports_dir,
            n_estimators=n_estimators,
            rf_max_depth=rf_max_depth,
            xgb_max_depth=xgb_max_depth,
            random_state=random_state,
            schema_path=schema_path,
        )

    full_report = _to_native(
        {
            "schema_version": schema.schema_version,
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "data_dir": str(data_path),
            "split_sizes": {
                "train": int(len(train_df)),
                "val": int(len(val_df)),
                "test": int(len(test_df)),
            },
            "hyperparameters": {
                "n_estimators": n_estimators,
                "rf_max_depth": rf_max_depth,
                "xgb_max_depth": xgb_max_depth,
                "random_state": random_state,
            },
            "tasks": task_reports,
        }
    )

    reports_path = Path(reports_dir)
    reports_path.mkdir(parents=True, exist_ok=True)
    report_file = reports_path / "supervised_training_report.json"
    with report_file.open("w", encoding="utf-8") as fh:
        json.dump(full_report, fh, indent=2)

    return full_report
