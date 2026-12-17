"""Leakage-free CIC-Darknet2020 data ingestion, cleaning, and stratified splitting."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from ai_core.schemas.loader import (
    get_feature_names,
    get_forbidden_columns,
    load_schema,
    normalize_column_name,
    resolve_cic_columns,
)

logger = logging.getLogger("netpulse.ai_core.preprocessing")

ANONYMITY_COL_CANDIDATES: tuple[str, ...] = (
    "label",
    "label1",
    "traffic_type",
    "traffic type",
    "category",
)
BEHAVIOR_COL_CANDIDATES: tuple[str, ...] = (
    "label.1",
    "label2",
    "label_1",
    "label 1",
    "application_type",
    "application type",
    "subcategory",
)

ANONYMITY_LABEL_MAP: dict[str, str] = {
    "non-tor": "normal",
    "nonvpn": "normal",
    "non-vpn": "normal",
    "normal": "normal",
    "vpn": "vpn",
    "tor": "tor",
}

KNOWN_BEHAVIOR_LABELS: frozenset[str] = frozenset(
    {
        "audio_streaming",
        "video_streaming",
        "file_transfer",
        "browsing",
        "chat",
        "email",
        "p2p",
        "voip",
    }
)


@dataclass(frozen=True)
class PreprocessingResult:
    """Container for split DataFrames and audit summary."""

    train_df: pd.DataFrame
    val_df: pd.DataFrame
    test_df: pd.DataFrame
    summary: dict[str, Any]


def load_raw_dataset(input_path: Path | str) -> pd.DataFrame:
    """Read a raw CSV dataset with UTF-8 BOM and Latin-1 fallback."""
    path = Path(input_path)
    if not path.is_file():
        raise FileNotFoundError(f"Raw dataset file not found: {path}")

    try:
        return pd.read_csv(path, encoding="utf-8-sig", low_memory=False)
    except UnicodeDecodeError:
        logger.warning("UTF-8 decode failed for %s; falling back to latin-1.", path)
        return pd.read_csv(path, encoding="latin-1", low_memory=False)


def _resolve_single_label_col(
    norm_to_raw: dict[str, str],
    candidates: tuple[str, ...],
    explicit_col: str | None,
    role_name: str,
) -> str:
    """Resolve a single target label column from explicit override or candidate list."""
    if explicit_col is not None:
        norm_explicit = normalize_column_name(explicit_col)
        if norm_explicit not in norm_to_raw:
            raise ValueError(
                f"Explicit {role_name} column '{explicit_col}' not found in dataset columns."
            )
        return norm_to_raw[norm_explicit]

    matches = [norm_to_raw[c] for c in candidates if c in norm_to_raw]
    if not matches:
        raise ValueError(
            f"Could not detect {role_name} column. Expected one of {candidates}."
        )
    if len(matches) > 1:
        raise ValueError(
            f"Ambiguous {role_name} columns detected: {matches}. "
            f"Specify --{role_name}-col explicitly."
        )
    return matches[0]


def detect_label_columns(
    raw_columns: list[str] | pd.Index,
    anonymity_col: str | None = None,
    behavior_col: str | None = None,
) -> tuple[str, str]:
    """Detect anonymity and behavior label columns across CIC-Darknet2020 variants."""
    norm_to_raw: dict[str, str] = {}
    for col in raw_columns:
        norm = normalize_column_name(str(col))
        if norm not in norm_to_raw:
            norm_to_raw[norm] = str(col)

    resolved_anon = _resolve_single_label_col(
        norm_to_raw, ANONYMITY_COL_CANDIDATES, anonymity_col, "anonymity"
    )
    resolved_behav = _resolve_single_label_col(
        norm_to_raw, BEHAVIOR_COL_CANDIDATES, behavior_col, "behavior"
    )

    if resolved_anon == resolved_behav:
        raise ValueError(
            f"Anonymity and behavior resolved to the same column: '{resolved_anon}'."
        )

    return resolved_anon, resolved_behav


def _normalize_anonymity_label(value: Any) -> str | None:
    """Normalize anonymity label variants to {'normal', 'vpn', 'tor'} or None."""
    if pd.isna(value):
        return None
    cleaned = str(value).strip().lower()
    return ANONYMITY_LABEL_MAP.get(cleaned)


def _normalize_behavior_label(value: Any) -> str | None:
    """Normalize behavior label variants to lowercase snake_case or None."""
    if pd.isna(value):
        return None
    cleaned = re.sub(r"[\s\-]+", "_", str(value).strip().lower())
    if cleaned in KNOWN_BEHAVIOR_LABELS:
        return cleaned
    return None


def clean_and_normalize(
    raw_df: pd.DataFrame,
    anonymity_col: str | None = None,
    behavior_col: str | None = None,
    schema_path: Path | str | None = None,
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Project to 18 canonical features, clean invalid values, normalize labels, and deduplicate."""
    feature_names = get_feature_names(schema_path)
    forbidden_norm = {normalize_column_name(c) for c in get_forbidden_columns(schema_path)}

    col_mapping = resolve_cic_columns([str(c) for c in raw_df.columns], schema_path=schema_path)
    raw_anon_col, raw_behav_col = detect_label_columns(
        raw_df.columns, anonymity_col=anonymity_col, behavior_col=behavior_col
    )

    selected_raw_cols = [*col_mapping.keys(), raw_anon_col, raw_behav_col]
    df = raw_df[selected_raw_cols].copy()
    rename_map = {**col_mapping, raw_anon_col: "anonymity_label", raw_behav_col: "behavior_label"}
    df = df.rename(columns=rename_map)

    # Anti-leakage assertion: ensure no forbidden columns survive projection
    surviving_forbidden = [
        col for col in df.columns if normalize_column_name(col) in forbidden_norm
    ]
    if surviving_forbidden:
        raise RuntimeError(f"Forbidden leakage columns survived projection: {surviving_forbidden}")

    # Numeric coercion & Inf -> NaN
    for feat in feature_names:
        df[feat] = pd.to_numeric(df[feat], errors="coerce").astype("float64")
    df[feature_names] = df[feature_names].replace([np.inf, -np.inf], np.nan)

    before_missing = len(df)
    df = df.dropna(subset=[*feature_names, "anonymity_label", "behavior_label"]).copy()
    dropped_missing_or_inf = before_missing - len(df)

    # Physical validity check: counts, lengths, durations, and rates cannot be negative
    non_negative_cols = [
        feat
        for feat in feature_names
        if any(
            token in feat
            for token in ("duration", "bytes", "packets", "pkt_len", "iat", "down_up_ratio")
        )
    ]
    before_neg = len(df)
    invalid_neg_mask = (df[non_negative_cols] < 0).any(axis=1)
    df = df.loc[~invalid_neg_mask].copy()
    dropped_negative_values = before_neg - len(df)

    # Label normalization
    df["anonymity_label"] = df["anonymity_label"].map(_normalize_anonymity_label)
    before_anon = len(df)
    df = df.dropna(subset=["anonymity_label"]).copy()
    dropped_unknown_anonymity = before_anon - len(df)

    df["behavior_label"] = df["behavior_label"].map(_normalize_behavior_label)
    before_behav = len(df)
    df = df.dropna(subset=["behavior_label"]).copy()
    dropped_unknown_behavior = before_behav - len(df)

    # Deduplicate before splitting to prevent train/test leakage
    ordered_cols = [*feature_names, "anonymity_label", "behavior_label"]
    df = df[ordered_cols]
    before_dedup = len(df)
    df = df.drop_duplicates(subset=ordered_cols, keep="first").reset_index(drop=True)
    dropped_duplicates = before_dedup - len(df)

    drop_counts = {
        "missing_or_inf": dropped_missing_or_inf,
        "negative_values": dropped_negative_values,
        "unknown_anonymity_labels": dropped_unknown_anonymity,
        "unknown_behavior_labels": dropped_unknown_behavior,
        "duplicates": dropped_duplicates,
        "total_dropped": (
            dropped_missing_or_inf
            + dropped_negative_values
            + dropped_unknown_anonymity
            + dropped_unknown_behavior
            + dropped_duplicates
        ),
    }
    return df, drop_counts


def _can_stratify(series: pd.Series, val_size: float, test_size: float) -> bool:
    """Check whether a stratification series has enough samples per class for two splits."""
    if series.empty:
        return False
    counts = series.value_counts()
    n_classes = len(counts)
    if counts.min() < 3:
        return False
    n_total = len(series)
    n_test = int(round(n_total * test_size))
    n_val = int(round(n_total * val_size))
    return n_test >= n_classes and n_val >= n_classes


def split_dataset(
    df: pd.DataFrame,
    val_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, str]:
    """Perform deterministic stratified 3-way split with graceful rare-stratum fallback."""
    if not (0.0 < val_size < 1.0) or not (0.0 < test_size < 1.0):
        raise ValueError("val_size and test_size must both be between 0 and 1.")
    if val_size + test_size >= 1.0:
        raise ValueError("val_size + test_size must be strictly less than 1.0.")
    if len(df) < 3:
        raise ValueError(f"Dataset too small to split into train/val/test: {len(df)} rows.")

    composite = df["anonymity_label"] + "__" + df["behavior_label"]

    strat_mode: str
    strat_key: pd.Series | None

    if _can_stratify(composite, val_size, test_size):
        strat_mode = "composite"
        strat_key = composite
    elif _can_stratify(df["behavior_label"], val_size, test_size):
        logger.warning(
            "Rare composite strata (<3 samples or too few split rows); "
            "falling back to stratification by behavior_label."
        )
        strat_mode = "behavior_label"
        strat_key = df["behavior_label"]
    elif _can_stratify(df["anonymity_label"], val_size, test_size):
        logger.warning(
            "Rare behavior strata; falling back to stratification by anonymity_label."
        )
        strat_mode = "anonymity_label"
        strat_key = df["anonymity_label"]
    else:
        logger.warning(
            "Dataset strata too small for stratified splitting; falling back to unstratified split."
        )
        strat_mode = "unstratified"
        strat_key = None

    train_val_df, test_df = train_test_split(
        df,
        test_size=test_size,
        random_state=random_state,
        stratify=strat_key,
    )

    relative_val_size = val_size / (1.0 - test_size)
    strat_key_tv: pd.Series | None = None
    if strat_key is not None:
        strat_key_tv = strat_key.loc[train_val_df.index]
        if strat_key_tv.value_counts().min() < 2:
            logger.warning(
                "Train+val stratum has <2 samples for second split; using unstratified val split."
            )
            strat_key_tv = None
            strat_mode = f"{strat_mode}_partial"

    train_df, val_df = train_test_split(
        train_val_df,
        test_size=relative_val_size,
        random_state=random_state,
        stratify=strat_key_tv,
    )

    return (
        train_df.reset_index(drop=True),
        val_df.reset_index(drop=True),
        test_df.reset_index(drop=True),
        strat_mode,
    )


def _build_split_summary(df: pd.DataFrame) -> dict[str, Any]:
    """Summarize row count and label distributions for a dataset split."""
    return {
        "rows": int(len(df)),
        "anonymity_distribution": {
            str(k): int(v) for k, v in df["anonymity_label"].value_counts().items()
        },
        "behavior_distribution": {
            str(k): int(v) for k, v in df["behavior_label"].value_counts().items()
        },
    }


def run_preprocessing(
    input_path: Path | str,
    output_dir: Path | str,
    val_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
    anonymity_col: str | None = None,
    behavior_col: str | None = None,
    schema_path: Path | str | None = None,
) -> PreprocessingResult:
    """Execute full preprocessing pipeline and write train/val/test CSVs and JSON summary."""
    schema = load_schema(schema_path)
    feature_names = schema.get_feature_names()

    raw_df = load_raw_dataset(input_path)
    total_raw_rows = int(len(raw_df))

    cleaned_df, drop_counts = clean_and_normalize(
        raw_df,
        anonymity_col=anonymity_col,
        behavior_col=behavior_col,
        schema_path=schema_path,
    )

    train_df, val_df, test_df, strat_mode = split_dataset(
        cleaned_df,
        val_size=val_size,
        test_size=test_size,
        random_state=random_state,
    )

    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    train_df.to_csv(out_path / "train.csv", index=False, encoding="utf-8")
    val_df.to_csv(out_path / "val.csv", index=False, encoding="utf-8")
    test_df.to_csv(out_path / "test.csv", index=False, encoding="utf-8")

    train_feature_stats = {
        feat: {
            "min": float(train_df[feat].min()),
            "mean": float(train_df[feat].mean()),
            "max": float(train_df[feat].max()),
        }
        for feat in feature_names
    }

    summary: dict[str, Any] = {
        "schema_version": schema.schema_version,
        "input_path": str(input_path),
        "total_raw_rows": total_raw_rows,
        "dropped": drop_counts,
        "clean_rows": int(len(cleaned_df)),
        "stratification_mode": strat_mode,
        "random_state": random_state,
        "splits": {
            "train": _build_split_summary(train_df),
            "val": _build_split_summary(val_df),
            "test": _build_split_summary(test_df),
        },
        "train_feature_stats": train_feature_stats,
    }

    with (out_path / "preprocess_summary.json").open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    return PreprocessingResult(
        train_df=train_df,
        val_df=val_df,
        test_df=test_df,
        summary=summary,
    )
