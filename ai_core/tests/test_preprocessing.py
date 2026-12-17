"""Unit and integration tests for CIC-Darknet2020 preprocessing pipeline."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest

from ai_core.preprocessing import run_preprocessing
from ai_core.schemas.loader import get_feature_names, get_forbidden_columns, normalize_column_name
from ai_core.scripts.preprocess import main as cli_main


def _make_valid_row(
    seed: int,
    anon: str = "Non-Tor",
    behavior: str = "Browsing",
) -> dict[str, object]:
    """Generate a realistic synthetic CIC-Darknet2020 row with leakage columns."""
    base = float(seed + 1)
    return {
        "Flow ID": f"10.0.0.{seed % 250}-1.1.1.1-443-12345-6",
        "Src IP": f"10.0.0.{seed % 250}",
        "Dst IP": "1.1.1.1",
        "Src Port": 10000 + seed,
        "Dst Port": 443,
        "Timestamp": "01/01/2020 12:00:00",
        "  flow duration ": 1000.0 * base,
        "Total Fwd Packet": 5 + seed,
        "TOTAL BWD PACKETS": 4 + seed,
        "Total Length of Fwd Packet": 500 + seed * 10,
        "Total Length of Bwd Packet": 400 + seed * 10,
        "Fwd Packet Length Max": 200.0 + seed,
        "Fwd Packet Length Mean": 100.0 + seed * 0.5,
        "Bwd Packet Length Max": 180.0 + seed,
        "Bwd Packet Length Mean": 90.0 + seed * 0.5,
        "Packet Length Min": 40.0,
        "Packet Length Max": 200.0 + seed,
        "Packet Length Mean": 95.0 + seed * 0.5,
        "Packet Length Std": 25.0,
        "Flow  Bytes/s": 900.0 * base,
        "flow packets/s": 9.0 * base,
        "Flow IAT Mean": 125.0 * base,
        "Flow IAT Std": 15.0 * base,
        "Down/Up Ratio": 0.8,
        "Label": anon,
        "Label.1": behavior,
    }


def _build_synthetic_dataset(tmp_path: Path) -> Path:
    """Create a synthetic CIC-Darknet2020 CSV containing dirty, duplicate, and quirk rows."""
    rows: list[dict[str, object]] = []
    label_pairs = [
        ("Non-Tor", "Browsing"),
        ("NonVPN", "AUDIO-STREAMING"),
        ("Non-VPN", "Audio-Streaming"),
        ("VPN", "File-transfer"),
        ("VPN", "Video-streaming"),
        ("Tor", "Chat"),
        ("Normal", "VOIP"),
    ]

    # 140 clean distinct rows (20 per label pair)
    idx = 0
    for _ in range(20):
        for anon, behav in label_pairs:
            rows.append(_make_valid_row(idx, anon=anon, behavior=behav))
            idx += 1

    # Add exact duplicate of row 0
    rows.append(dict(rows[0]))

    # Add dirty rows: Infinity, -Infinity, NaN, non-numeric, negative duration, negative bytes/s
    inf_row = _make_valid_row(900, "VPN", "Chat")
    inf_row["Flow  Bytes/s"] = "Infinity"
    rows.append(inf_row)

    neg_inf_row = _make_valid_row(901, "VPN", "Chat")
    neg_inf_row["flow packets/s"] = "-Infinity"
    rows.append(neg_inf_row)

    nan_row = _make_valid_row(902, "Tor", "Browsing")
    nan_row["Packet Length Std"] = "not_a_number"
    rows.append(nan_row)

    neg_dur_row = _make_valid_row(903, "Normal", "Email")
    neg_dur_row["  flow duration "] = -50.0
    rows.append(neg_dur_row)

    neg_rate_row = _make_valid_row(904, "Normal", "P2P")
    neg_rate_row["Flow  Bytes/s"] = -1.0
    rows.append(neg_rate_row)

    # Unknown label rows
    unk_anon = _make_valid_row(905, "DarkProxy", "Browsing")
    rows.append(unk_anon)

    unk_behav = _make_valid_row(906, "VPN", "UnknownApp")
    rows.append(unk_behav)

    csv_path = tmp_path / "raw_darknet.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False, encoding="utf-8")
    return csv_path


def test_preprocessing_cleaning_dedup_and_splits(tmp_path: Path) -> None:
    """Verify cleaning, label normalization, anti-leakage, dedup, and 70/15/15 split."""
    raw_csv = _build_synthetic_dataset(tmp_path)
    out_dir = tmp_path / "processed"

    result = run_preprocessing(
        input_path=raw_csv,
        output_dir=out_dir,
        val_size=0.15,
        test_size=0.15,
        random_state=42,
    )

    expected_features = get_feature_names()
    expected_cols = [*expected_features, "anonymity_label", "behavior_label"]
    forbidden_norm = {normalize_column_name(c) for c in get_forbidden_columns()}

    for split_df in (result.train_df, result.val_df, result.test_df):
        assert list(split_df.columns) == expected_cols
        assert len(split_df.columns) == 20
        assert all(normalize_column_name(c) not in forbidden_norm for c in split_df.columns)
        assert not split_df.isna().any().any()

    # 140 clean distinct rows: ~98 train, ~21 val, ~21 test
    summary = result.summary
    assert summary["total_raw_rows"] == 148
    assert summary["dropped"]["missing_or_inf"] == 3
    assert summary["dropped"]["negative_values"] == 2
    assert summary["dropped"]["unknown_anonymity_labels"] == 1
    assert summary["dropped"]["unknown_behavior_labels"] == 1
    assert summary["dropped"]["duplicates"] == 1
    assert summary["clean_rows"] == 140

    assert len(result.train_df) == 98
    assert len(result.val_df) == 21
    assert len(result.test_df) == 21

    # Verify normalized labels
    all_cleaned = pd.concat([result.train_df, result.val_df, result.test_df], ignore_index=True)
    assert set(all_cleaned["anonymity_label"].unique()) == {"normal", "vpn", "tor"}
    assert "audio_streaming" in set(all_cleaned["behavior_label"].unique())
    assert "file_transfer" in set(all_cleaned["behavior_label"].unique())
    assert "video_streaming" in set(all_cleaned["behavior_label"].unique())
    assert "voip" in set(all_cleaned["behavior_label"].unique())

    # Verify zero exact-row overlap between train, val, and test
    train_tuples = set(map(tuple, result.train_df.to_numpy()))
    val_tuples = set(map(tuple, result.val_df.to_numpy()))
    test_tuples = set(map(tuple, result.test_df.to_numpy()))
    assert train_tuples.isdisjoint(val_tuples)
    assert train_tuples.isdisjoint(test_tuples)
    assert val_tuples.isdisjoint(test_tuples)

    # Verify deterministic reproducibility
    out_dir_2 = tmp_path / "processed_2"
    result_2 = run_preprocessing(
        input_path=raw_csv,
        output_dir=out_dir_2,
        val_size=0.15,
        test_size=0.15,
        random_state=42,
    )
    pd.testing.assert_frame_equal(result.train_df, result_2.train_df)
    pd.testing.assert_frame_equal(result.val_df, result_2.val_df)
    pd.testing.assert_frame_equal(result.test_df, result_2.test_df)


def test_rare_stratum_fallback(tmp_path: Path) -> None:
    """Verify rare composite stratum (<3 samples) falls back gracefully without crashing."""
    rows = [_make_valid_row(i, anon="Non-Tor", behavior="Browsing") for i in range(25)]
    rows.extend([_make_valid_row(100 + i, anon="VPN", behavior="Chat") for i in range(25)])
    # Single rare composite stratum: Tor + Email (1 sample)
    rows.append(_make_valid_row(200, anon="Tor", behavior="Email"))

    csv_path = tmp_path / "rare.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False, encoding="utf-8")

    result = run_preprocessing(input_path=csv_path, output_dir=tmp_path / "out")
    assert result.summary["clean_rows"] == 51
    assert result.summary["stratification_mode"] != "composite"


def test_cli_end_to_end_and_missing_file(tmp_path: Path) -> None:
    """Verify CLI creates expected artifacts on success and exits non-zero on missing input."""
    raw_csv = _build_synthetic_dataset(tmp_path)
    out_dir = tmp_path / "cli_out"

    exit_code = cli_main(["--input", str(raw_csv), "--output-dir", str(out_dir)])
    assert exit_code == 0
    assert (out_dir / "train.csv").is_file()
    assert (out_dir / "val.csv").is_file()
    assert (out_dir / "test.csv").is_file()
    assert (out_dir / "preprocess_summary.json").is_file()

    summary = json.loads((out_dir / "preprocess_summary.json").read_text(encoding="utf-8"))
    assert summary["schema_version"] == "1.0.0"

    # Missing input should return non-zero without crashing
    missing_exit = cli_main(["--input", str(tmp_path / "does_not_exist.csv")])
    assert missing_exit == 1

    # Also verify running directly as a script path works
    proc = subprocess.run(
        [sys.executable, "ai_core/scripts/preprocess.py", "--input", str(tmp_path / "missing.csv")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "Input dataset not found" in proc.stdout or "Input dataset not found" in proc.stderr


def test_invalid_split_fractions_raise(tmp_path: Path) -> None:
    """Verify invalid val_size/test_size raises ValueError."""
    raw_csv = _build_synthetic_dataset(tmp_path)
    with pytest.raises(ValueError):
        run_preprocessing(raw_csv, tmp_path / "bad", val_size=0.6, test_size=0.5)
