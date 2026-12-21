"""Inference-only interface for the future session-aware forecast model."""

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .model_registry import load_latest

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class ForecastV2Result:
    """Session escalation and next-stage forecast output."""

    status: Literal["not_trained", "abstain", "ok"]
    escalation_probability: float | None
    next_steps: list[tuple[str, float]]
    confidence: float
    model_version: str


def predict(session: list[dict], features: dict,
            model_dir: Path | str | None = None) -> ForecastV2Result:
    """Return a safe abstention until a compatible inference head is implemented."""
    try:
        model = load_latest(model_dir)
        if model is None:
            return ForecastV2Result("not_trained", None, [], 0.0, "none")
        # This batch defines the interface and registry only; it deliberately does not train
        # or invent predictions from metadata without a compatible inference implementation.
        return ForecastV2Result("abstain", None, [], 0.0, model.version)
    except Exception:
        LOG.exception("Forecast v2 prediction failed; returning an abstention")
        return ForecastV2Result("abstain", None, [], 0.0, "unavailable")
