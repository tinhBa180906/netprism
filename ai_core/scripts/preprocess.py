"""CLI runner for CIC-Darknet2020 data ingestion and preprocessing."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

# Allow running both as `python -m ai_core.scripts.preprocess` and directly by path.
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ai_core.preprocessing import run_preprocessing  # noqa: E402


def _setup_cli_logging() -> logging.Logger:
    """Configure standalone CLI logging without importing backend modules."""
    logger = logging.getLogger("netpulse.ai_core")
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
    """Create CLI argument parser for preprocessing."""
    parser = argparse.ArgumentParser(
        description="Preprocess CIC-Darknet2020 CSV into canonical train/val/test splits."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("data/raw/Darknet.csv"),
        help="Path to raw CIC-Darknet2020 CSV (default: data/raw/Darknet.csv).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/processed"),
        help="Output directory for train/val/test CSVs and summary JSON.",
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.15,
        help="Fraction of cleaned rows reserved for test split (default: 0.15).",
    )
    parser.add_argument(
        "--val-size",
        type=float,
        default=0.15,
        help="Fraction of cleaned rows reserved for validation split (default: 0.15).",
    )
    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for deterministic splitting (default: 42).",
    )
    parser.add_argument(
        "--anonymity-col",
        type=str,
        default=None,
        help="Optional explicit column name for anonymity label.",
    )
    parser.add_argument(
        "--behavior-col",
        type=str,
        default=None,
        help="Optional explicit column name for application behavior label.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run preprocessing CLI and return process exit code."""
    logger = _setup_cli_logging()
    args = build_parser().parse_args(argv)

    if not args.input.is_file():
        logger.error(
            "Input dataset not found at '%s'. Please download CIC-Darknet2020 and place "
            "Darknet.csv at '%s' (or pass --input <path>).",
            args.input,
            args.input,
        )
        return 1

    try:
        result = run_preprocessing(
            input_path=args.input,
            output_dir=args.output_dir,
            val_size=args.val_size,
            test_size=args.test_size,
            random_state=args.random_state,
            anonymity_col=args.anonymity_col,
            behavior_col=args.behavior_col,
        )
    except Exception as exc:
        logger.error("Preprocessing failed: %s", exc)
        return 1

    summary = result.summary
    logger.info(
        "Preprocessing complete: raw=%d clean=%d train=%d val=%d test=%d (strategy=%s)",
        summary["total_raw_rows"],
        summary["clean_rows"],
        summary["splits"]["train"]["rows"],
        summary["splits"]["val"]["rows"],
        summary["splits"]["test"]["rows"],
        summary["stratification_mode"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
