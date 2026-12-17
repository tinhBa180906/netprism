"""Multi-model inference service combining Anonymity, Behavior, and Anomaly bundles."""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pandas as pd

from ai_core.anomaly import load_anomaly_bundle, predict_anomaly_bundle
from ai_core.schemas.loader import load_schema
from ai_core.training import load_model_bundle, predict_bundle
from backend.app.sniffer.flow_aggregator import FlowRecord

logger = logging.getLogger("netprism.backend.inference.predictor")

MODEL_FILENAMES: dict[str, str] = {
    "anonymity": "anonymity_model.joblib",
    "behavior": "behavior_model.joblib",
    "anomaly": "anomaly_model.joblib",
}


@dataclass(frozen=True)
class InferenceResult:
    """Unified multi-model prediction and alert synthesis for a single flow."""

    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: float
    end_time: float
    packet_count: int
    total_bytes: float
    features: dict[str, float]
    anonymity: dict[str, Any]
    behavior: dict[str, Any]
    anomaly: dict[str, Any]
    alert_level: Literal["normal", "suspicious", "high"]
    alert_reasons: list[str]
    inference_latency_ms: float
    predicted_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Return pure JSON-serializable dictionary representation."""
        return {
            "flow_id": str(self.flow_id),
            "src_ip": str(self.src_ip),
            "dst_ip": str(self.dst_ip),
            "src_port": int(self.src_port),
            "dst_port": int(self.dst_port),
            "protocol": str(self.protocol),
            "start_time": float(self.start_time),
            "end_time": float(self.end_time),
            "packet_count": int(self.packet_count),
            "total_bytes": float(self.total_bytes),
            "features": {str(k): float(v) for k, v in self.features.items()},
            "anonymity": {
                "label": str(self.anonymity["label"]),
                "confidence": float(self.anonymity["confidence"]),
                "probabilities": {
                    str(k): float(v) for k, v in self.anonymity["probabilities"].items()
                },
            },
            "behavior": {
                "label": str(self.behavior["label"]),
                "confidence": float(self.behavior["confidence"]),
                "probabilities": {
                    str(k): float(v) for k, v in self.behavior["probabilities"].items()
                },
            },
            "anomaly": {
                "is_anomaly": bool(self.anomaly["is_anomaly"]),
                "severity": str(self.anomaly["severity"]),
                "anomaly_score": float(self.anomaly["anomaly_score"]),
                "risk_score": float(self.anomaly["risk_score"]),
                "threshold_warning": float(self.anomaly["threshold_warning"]),
                "threshold_alert": float(self.anomaly["threshold_alert"]),
            },
            "alert_level": str(self.alert_level),
            "alert_reasons": [str(r) for r in self.alert_reasons],
            "inference_latency_ms": float(self.inference_latency_ms),
            "predicted_at_utc": str(self.predicted_at_utc),
        }


def _synthesize_alert(
    anonymity_pred: dict[str, Any],
    anomaly_pred: dict[str, Any],
) -> tuple[Literal["normal", "suspicious", "high"], list[str]]:
    """Combine anomaly severity and anonymity tunnel detection into explainable alerts."""
    reasons: list[str] = []

    severity = str(anomaly_pred["severity"])
    if severity == "high":
        reasons.append("high_anomaly_score")
    elif severity == "suspicious":
        reasons.append("elevated_anomaly_score")

    anon_label = str(anonymity_pred["label"])
    if anon_label == "tor":
        reasons.append("tor_tunnel_detected")
    elif anon_label == "vpn":
        reasons.append("vpn_tunnel_detected")

    if "high_anomaly_score" in reasons:
        level: Literal["normal", "suspicious", "high"] = "high"
    elif reasons:
        level = "suspicious"
    else:
        level = "normal"

    return level, reasons


class MultiModelInferenceService:
    """Loads, validates, and serves Anonymity, Behavior, and Anomaly model bundles."""

    def __init__(self, models_dir: Path | str, auto_load: bool = True) -> None:
        self.models_dir = Path(models_dir)
        self._schema = load_schema()
        self._feature_names = self._schema.get_feature_names()
        self._bundles: dict[str, dict[str, Any]] = {}
        self._missing_models: list[str] = []
        self.is_ready: bool = False

        if auto_load:
            self.load_models(strict=False)

    def _validate_bundle_contract(self, name: str, bundle: dict[str, Any]) -> None:
        if bundle.get("schema_version") != self._schema.schema_version:
            raise ValueError(
                f"Model '{name}' schema_version mismatch: expected "
                f"'{self._schema.schema_version}', got '{bundle.get('schema_version')}'."
            )
        if bundle.get("feature_names") != self._feature_names:
            raise ValueError(
                f"Model '{name}' feature_names do not match canonical schema."
            )

    def load_models(self, strict: bool = False) -> dict[str, Any]:
        """Load and validate all 3 model bundles; degrade gracefully if missing."""
        self._bundles.clear()
        self._missing_models.clear()
        self.is_ready = False

        loaders = {
            "anonymity": load_model_bundle,
            "behavior": load_model_bundle,
            "anomaly": load_anomaly_bundle,
        }

        for model_name, filename in MODEL_FILENAMES.items():
            bundle_path = self.models_dir / filename
            if not bundle_path.is_file():
                self._missing_models.append(model_name)
                msg = (
                    f"Model artifact '{model_name}' not found at '{bundle_path}'. "
                    "Run Phase 2 training scripts (`train_supervised`, `train_anomaly`) first."
                )
                if strict:
                    raise FileNotFoundError(msg)
                logger.warning(msg)
                continue

            bundle = loaders[model_name](bundle_path)
            self._validate_bundle_contract(model_name, bundle)
            # Avoid joblib thread-pool dispatch overhead on single-flow online inference
            if "model" in bundle and hasattr(bundle["model"], "n_jobs"):
                bundle["model"].n_jobs = 1
            if "pipeline" in bundle and hasattr(bundle["pipeline"][-1], "n_jobs"):
                bundle["pipeline"][-1].n_jobs = 1
            self._bundles[model_name] = bundle

        self.is_ready = len(self._bundles) == len(MODEL_FILENAMES)
        if self.is_ready:
            logger.info("All 3 model bundles loaded cleanly from %s.", self.models_dir)
        return self.get_status()

    def get_status(self) -> dict[str, Any]:
        """Return current model readiness, metadata, and missing artifacts."""
        loaded_meta = {
            name: {
                "algorithm": bundle.get("algorithm"),
                "schema_version": bundle.get("schema_version"),
                "trained_at_utc": bundle.get("trained_at_utc"),
                "metrics": bundle.get("metrics", {}),
            }
            for name, bundle in self._bundles.items()
        }
        return {
            "is_ready": self.is_ready,
            "models_dir": str(self.models_dir),
            "schema_version": self._schema.schema_version,
            "loaded_models": loaded_meta,
            "missing_models": list(self._missing_models),
        }

    def predict_flows(self, flows: Sequence[FlowRecord]) -> list[InferenceResult]:
        """Run unified batch inference across all 3 models for a sequence of FlowRecords."""
        if not self.is_ready:
            raise RuntimeError(
                "Inference service is not ready; missing model bundles: "
                f"{self._missing_models}"
            )
        if not flows:
            return []

        t0 = time.perf_counter()
        features_df = pd.DataFrame(
            [
                {feat: float(flow.features[feat]) for feat in self._feature_names}
                for flow in flows
            ],
            columns=self._feature_names,
            dtype="float64",
        )

        anon_preds = predict_bundle(self._bundles["anonymity"], features_df)
        behav_preds = predict_bundle(self._bundles["behavior"], features_df)
        anom_preds = predict_anomaly_bundle(self._bundles["anomaly"], features_df)

        elapsed_ms = max((time.perf_counter() - t0) * 1000.0, 1e-6)
        per_flow_latency_ms = elapsed_ms / len(flows)
        now_utc = datetime.now(UTC).isoformat()

        results: list[InferenceResult] = []
        for flow, anon_p, behav_p, anom_p in zip(
            flows, anon_preds, behav_preds, anom_preds, strict=True
        ):
            alert_level, alert_reasons = _synthesize_alert(anon_p, anom_p)
            total_bytes = float(
                flow.features["total_fwd_bytes"] + flow.features["total_bwd_bytes"]
            )
            results.append(
                InferenceResult(
                    flow_id=flow.flow_id,
                    src_ip=flow.src_ip,
                    dst_ip=flow.dst_ip,
                    src_port=flow.src_port,
                    dst_port=flow.dst_port,
                    protocol=flow.protocol,
                    start_time=flow.start_time,
                    end_time=flow.end_time,
                    packet_count=flow.packet_count,
                    total_bytes=total_bytes,
                    features=dict(flow.features),
                    anonymity=anon_p,
                    behavior=behav_p,
                    anomaly=anom_p,
                    alert_level=alert_level,
                    alert_reasons=alert_reasons,
                    inference_latency_ms=per_flow_latency_ms,
                    predicted_at_utc=now_utc,
                )
            )
        return results

    def predict_flow(self, flow: FlowRecord) -> InferenceResult:
        """Run unified inference for a single FlowRecord."""
        return self.predict_flows([flow])[0]
