"""Discover versioned Forecast v2 model artifacts in an ignored local directory."""

import json
import logging
import os
from dataclasses import dataclass, replace
from pathlib import Path

LOG = logging.getLogger(__name__)
MODEL_DIRECTORY_ENV = "NETSENTRY_V2_MODELS_DIR"
DEFAULT_MODEL_DIRECTORY = Path(__file__).resolve().parents[2] / "data" / "models_v2"


class ModelRegistryError(RuntimeError):
    """A model artifact or its metadata is invalid."""


@dataclass(frozen=True)
class ModelVersion:
    """Validated metadata and paths for one versioned model artifact."""

    version: str
    created_at: str
    horizon: int
    classes: tuple[str, ...]
    metrics: dict
    model_path: Path
    metadata_path: Path
    model: object | None = None


def _directory(model_dir: Path | str | None = None) -> Path:
    if model_dir is not None:
        return Path(model_dir).expanduser()
    override = os.environ.get(MODEL_DIRECTORY_ENV)
    return Path(override).expanduser() if override else DEFAULT_MODEL_DIRECTORY


def list_versions(model_dir: Path | str | None = None) -> list[ModelVersion]:
    """List valid paired .joblib/.json artifacts in creation order."""
    directory = _directory(model_dir)
    if not directory.exists():
        return []
    if not directory.is_dir():
        raise ModelRegistryError(f"Model directory is not a directory: {directory}")
    versions = []
    for metadata_path in directory.glob("*.json"):
        model_path = metadata_path.with_suffix(".joblib")
        if not model_path.is_file():
            continue
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            version, created_at = metadata["version"], metadata["created_at"]
            horizon, classes, metrics = metadata["horizon"], metadata["classes"], metadata["metrics"]
            if (not isinstance(version, str) or not version.strip() or version != metadata_path.stem
                    or not isinstance(created_at, str) or not created_at.strip()
                    or type(horizon) is not int or horizon <= 0
                    or not isinstance(classes, list) or not classes
                    or not all(isinstance(item, str) and item for item in classes)
                    or not isinstance(metrics, dict)):
                raise ValueError("metadata fields do not match the model registry schema")
            versions.append(ModelVersion(version, created_at, horizon, tuple(classes), metrics,
                                         model_path, metadata_path))
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            LOG.error("Invalid model metadata at %s (%s)", metadata_path, type(exc).__name__)
            raise ModelRegistryError(f"Invalid model metadata: {metadata_path}") from None
    return sorted(versions, key=lambda item: (item.created_at, item.version))


def load_latest(model_dir: Path | str | None = None) -> ModelVersion | None:
    """Load and return the newest validated model and its metadata, or None if absent."""
    versions = list_versions(model_dir)
    if not versions:
        return None
    latest = versions[-1]
    try:
        import joblib

        model = joblib.load(latest.model_path)
    except Exception as exc:
        LOG.error("Could not load model artifact %s (%s)", latest.model_path, type(exc).__name__)
        raise ModelRegistryError(f"Could not load model artifact: {latest.model_path}") from None
    return replace(latest, model=model)
