"""Multi-model inference service package."""

from backend.app.inference.predictor import InferenceResult, MultiModelInferenceService

__all__ = [
    "InferenceResult",
    "MultiModelInferenceService",
]
