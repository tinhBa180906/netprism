"""Unit tests for canonical feature schema loader and CIC column resolution."""

from __future__ import annotations

import pytest

from ai_core.schemas.loader import (
    get_feature_names,
    get_forbidden_columns,
    load_schema,
    normalize_column_name,
    resolve_cic_columns,
)


def test_schema_loads_and_validates() -> None:
    """Verify feature_schema.json passes all structural and leakage checks."""
    schema = load_schema()
    assert schema.feature_count == 18
    assert schema.time_unit == "us"
    assert [f.index for f in schema.features] == list(range(18))

    names = get_feature_names()
    assert len(names) == 18
    assert names[0] == "flow_duration"
    assert names[-1] == "down_up_ratio"

    forbidden = get_forbidden_columns()
    assert "Src IP" in forbidden
    assert "Dst Port" in forbidden
    assert set(names).isdisjoint(set(forbidden))


def test_normalize_column_name() -> None:
    """Verify whitespace stripping, collapsing, and lowercasing."""
    assert normalize_column_name("  Flow   Duration ") == "flow duration"
    assert normalize_column_name("TOTAL BWD PACKETS") == "total bwd packets"


def test_resolve_cic_columns_messy_headers() -> None:
    """Verify messy CIC headers resolve to exact canonical feature names."""
    messy_headers = [
        "Flow ID",
        "  flow duration ",
        "Total Fwd Packet",
        "TOTAL BWD PACKETS",
        "Total Length of Fwd Packet",
        "Total Length of Bwd Packet",
        "Fwd Packet Length Max",
        "Fwd Packet Length Mean",
        "Bwd Packet Length Max",
        "Bwd Packet Length Mean",
        "Packet Length Min",
        "Packet Length Max",
        "Packet Length Mean",
        "Packet Length Std",
        "Flow  Bytes/s",
        "flow packets/s",
        "Flow IAT Mean",
        "Flow IAT Std",
        "Down/Up Ratio",
        "Label",
    ]
    resolved = resolve_cic_columns(messy_headers)
    assert len(resolved) == 18
    assert resolved["  flow duration "] == "flow_duration"
    assert resolved["TOTAL BWD PACKETS"] == "total_bwd_packets"
    assert resolved["Flow  Bytes/s"] == "flow_bytes_per_sec"
    assert list(resolved.values()) == get_feature_names()


def test_resolve_cic_columns_missing_raises() -> None:
    """Verify ValueError is raised listing missing canonical features."""
    incomplete_headers = ["Flow Duration", "Total Fwd Packet"]
    with pytest.raises(ValueError) as exc_info:
        resolve_cic_columns(incomplete_headers)

    message = str(exc_info.value)
    assert "total_bwd_packets" in message
    assert "down_up_ratio" in message
