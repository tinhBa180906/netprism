"""Canonical feature schema loader and validator for NetPulse ETA."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent / "feature_schema.json"
EXPECTED_FEATURE_COUNT = 18
EXPECTED_TIME_UNIT = "us"


@dataclass(frozen=True)
class FeatureDefinition:
    """Metadata for a single canonical flow feature."""

    index: int
    name: str
    dtype: str
    unit: str
    cic_column: str
    description: str


@dataclass(frozen=True)
class FeatureSchema:
    """Validated canonical 18-feature schema."""

    schema_version: str
    schema_name: str
    description: str
    time_unit: str
    feature_count: int
    forbidden_leakage_columns: tuple[str, ...]
    cic_darknet2020_column_mapping: dict[str, str]
    features: tuple[FeatureDefinition, ...]

    def get_feature_names(self) -> list[str]:
        """Return ordered canonical feature names."""
        return [feature.name for feature in self.features]

    def get_forbidden_columns(self) -> list[str]:
        """Return forbidden leakage column names."""
        return list(self.forbidden_leakage_columns)


def normalize_column_name(name: str) -> str:
    """Normalize a column header by stripping, collapsing spaces, and lowercasing."""
    return " ".join(name.strip().split()).lower()


def load_schema(schema_path: Path | str | None = None) -> FeatureSchema:
    """Load and strictly validate the canonical feature schema JSON."""
    path = Path(schema_path) if schema_path is not None else DEFAULT_SCHEMA_PATH
    if not path.is_file():
        raise FileNotFoundError(f"Feature schema file not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)

    feature_count = raw.get("feature_count")
    if feature_count != EXPECTED_FEATURE_COUNT:
        raise ValueError(
            f"Invalid feature_count: expected {EXPECTED_FEATURE_COUNT}, got {feature_count}"
        )

    time_unit = raw.get("time_unit")
    if time_unit != EXPECTED_TIME_UNIT:
        raise ValueError(
            f"Invalid time_unit: expected '{EXPECTED_TIME_UNIT}', got '{time_unit}'"
        )

    raw_features = raw.get("features", [])
    if len(raw_features) != EXPECTED_FEATURE_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_FEATURE_COUNT} features in schema, found {len(raw_features)}"
        )

    features = tuple(
        FeatureDefinition(
            index=item["index"],
            name=item["name"],
            dtype=item["dtype"],
            unit=item["unit"],
            cic_column=item["cic_column"],
            description=item["description"],
        )
        for item in raw_features
    )

    indices = [f.index for f in features]
    if indices != list(range(EXPECTED_FEATURE_COUNT)):
        raise ValueError(
            f"Feature indices must be contiguous 0..{EXPECTED_FEATURE_COUNT - 1}, got {indices}"
        )

    forbidden = tuple(raw.get("forbidden_leakage_columns", []))
    forbidden_normalized = {normalize_column_name(col) for col in forbidden}
    feature_names_normalized = {normalize_column_name(f.name) for f in features}
    cic_names_normalized = {normalize_column_name(f.cic_column) for f in features}

    overlap = (feature_names_normalized | cic_names_normalized) & forbidden_normalized
    if overlap:
        raise ValueError(
            f"Overlap detected between features and forbidden columns: {sorted(overlap)}"
        )

    cic_mapping = dict(raw.get("cic_darknet2020_column_mapping", {}))

    return FeatureSchema(
        schema_version=raw["schema_version"],
        schema_name=raw["schema_name"],
        description=raw.get("description", ""),
        time_unit=time_unit,
        feature_count=feature_count,
        forbidden_leakage_columns=forbidden,
        cic_darknet2020_column_mapping=cic_mapping,
        features=features,
    )


def get_feature_names(schema_path: Path | str | None = None) -> list[str]:
    """Return ordered canonical feature names from the feature schema."""
    return load_schema(schema_path).get_feature_names()


def get_forbidden_columns(schema_path: Path | str | None = None) -> list[str]:
    """Return forbidden leakage columns from the feature schema."""
    return load_schema(schema_path).get_forbidden_columns()


def resolve_cic_columns(
    raw_columns: Iterable[str],
    schema_path: Path | str | None = None,
) -> dict[str, str]:
    """Map raw CSV column headers to canonical feature names using normalized matching.

    Returns a dictionary of ``{raw_column_name: canonical_feature_name}`` in canonical order.
    Raises ``ValueError`` listing any missing canonical features.
    """
    schema = load_schema(schema_path)
    normalized_raw: dict[str, str] = {}
    for col in raw_columns:
        norm = normalize_column_name(col)
        if norm not in normalized_raw:
            normalized_raw[norm] = col

    resolved: dict[str, str] = {}
    missing: list[str] = []

    for feature in schema.features:
        expected_cic = schema.cic_darknet2020_column_mapping.get(
            feature.name, feature.cic_column
        )
        norm_cic = normalize_column_name(expected_cic)
        norm_canonical = normalize_column_name(feature.name)

        if norm_cic in normalized_raw:
            resolved[normalized_raw[norm_cic]] = feature.name
        elif norm_canonical in normalized_raw:
            resolved[normalized_raw[norm_canonical]] = feature.name
        else:
            missing.append(f"{feature.name} ('{expected_cic}')")

    if missing:
        raise ValueError(
            "Missing required canonical features in input columns: " + ", ".join(missing)
        )

    return resolved
