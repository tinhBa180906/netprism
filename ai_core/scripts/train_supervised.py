"""CLI runner for supervised training of Anonymity and Behavior models."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# Allow running both as `python -m ai_core.scripts.train_supervised` and directly by path.
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ai_core.training import run_supervised_training  # noqa: E402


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
    """Create CLI argument parser for supervised model training."""
    parser = argparse.ArgumentParser(
        description="Train and evaluate Anonymity and Behavior supervised models."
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
        help="Output directory for .joblib model bundles (default: artifacts/models).",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=Path("artifacts/reports"),
        help="Output directory for training report JSON and plots (default: artifacts/reports).",
    )
    parser.add_argument(
        "--n-estimators",
        type=int,
        default=200,
        help="Number of trees for Random Forest and XGBoost (default: 200).",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=20,
        help="Maximum tree depth for Random Forest (default: 20).",
    )
    parser.add_argument(
        "--xgb-max-depth",
        type=int,
        default=6,
        help="Maximum tree depth for XGBoost (default: 6).",
    )
    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for reproducibility (default: 42).",
    )
    parser.add_argument(
        "--tasks",
        type=str,
        default="all",
        choices=["all", "anonymity", "behavior"],
        help="Which supervised task(s) to train (default: all).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute supervised training CLI and return process exit code."""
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

    tasks = ["anonymity", "behavior"] if args.tasks == "all" else [args.tasks]

    try:
        report = run_supervised_training(
            data_dir=args.data_dir,
            models_dir=args.models_dir,
            reports_dir=args.reports_dir,
            tasks=tasks,
            n_estimators=args.n_estimators,
            rf_max_depth=args.max_depth,
            xgb_max_depth=args.xgb_max_depth,
            random_state=args.random_state,
        )
    except Exception as exc:
        logger.error("Supervised training failed: %s", exc)
        return 1

    for task_name, task_res in report["tasks"].items():
        logger.info(
            "Task '%s' winner=%s | val_f1_macro=%.4f | test_f1_macro=%.4f | test_accuracy=%.4f",
            task_name,
            task_res["winning_algorithm"],
            task_res["candidate_val_metrics"][task_res["winning_algorithm"]]["f1_macro"],
            task_res["test_metrics"]["f1_macro"],
            task_res["test_metrics"]["accuracy"],
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
