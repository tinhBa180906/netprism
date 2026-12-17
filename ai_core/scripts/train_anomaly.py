"""CLI runner for unsupervised Isolation Forest anomaly detection training."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# Allow running both as `python -m ai_core.scripts.train_anomaly` and directly by path.
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ai_core.anomaly import train_and_evaluate_anomaly  # noqa: E402


def _setup_cli_logging() -> logging.Logger:
    """Configure standalone CLI logging under netprism.ai_core."""
    logger = logging.getLogger("netprism.ai_core")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.StreamHandler(stream=sys.stdout)
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
        )
        logger.addHandler(handler)
    return logger


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for anomaly detector training."""
    parser = argparse.ArgumentParser(
        description="Train and calibrate Isolation Forest anomaly detector on normal flows."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("data/processed"),
        help="Directory containing train.csv, val.csv, test.csv (default: data/processed).",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=Path("artifacts/models"),
        help="Output directory for anomaly_model.joblib (default: artifacts/models).",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=Path("artifacts/reports"),
        help="Output directory for report JSON and score plot (default: artifacts/reports).",
    )
    parser.add_argument(
        "--n-estimators",
        type=int,
        default=200,
        help="Number of trees in Isolation Forest (default: 200).",
    )
    parser.add_argument(
        "--warning-quantile",
        type=float,
        default=0.95,
        help="Validation normal quantile for warning threshold (default: 0.95).",
    )
    parser.add_argument(
        "--alert-quantile",
        type=float,
        default=0.99,
        help="Validation normal quantile for alert threshold (default: 0.99).",
    )
    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for reproducibility (default: 42).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute anomaly training CLI and return process exit code."""
    logger = _setup_cli_logging()
    args = build_parser().parse_args(argv)

    required_files = [args.data_dir / name for name in ("train.csv", "val.csv", "test.csv")]
    missing = [str(p) for p in required_files if not p.is_file()]
    if missing:
        logger.error(
            "Processed dataset file(s) missing: %s. Run `python -m ai_core.scripts.preprocess` "
            "first to generate train/val/test splits.",
            ", ".join(missing),
        )
        return 1

    try:
        report = train_and_evaluate_anomaly(
            data_dir=args.data_dir,
            models_dir=args.models_dir,
            reports_dir=args.reports_dir,
            n_estimators=args.n_estimators,
            warning_quantile=args.warning_quantile,
            alert_quantile=args.alert_quantile,
            random_state=args.random_state,
        )
    except Exception as exc:
        logger.error("Anomaly training failed: %s", exc)
        return 1

    cal = report["calibration"]
    normal_eval = report["test_evaluation"]["by_anonymity_label"].get("normal", {})
    logger.info(
        "Anomaly model calibrated: warning=%.4f alert=%.4f | test_normal_alert_rate=%.4f",
        cal["threshold_warning"],
        cal["threshold_alert"],
        normal_eval.get("high_alert_rate", 0.0),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
