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


def session_hash(value: dict) -> str:
    """Fingerprint an inert session model or its evaluation report."""
    import hashlib
    raw = json.dumps(value, sort_keys=True, separators=(",",":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def _session_path(version: str, model_dir: Path | str | None) -> Path:
    """Keep new session artifacts separate from older joblib experiments."""
    import re
    if not re.fullmatch("[a-f0-9]{64}",version):
        raise ModelRegistryError("Invalid session model version")
    # Preserve the full digest in a shorter, case-insensitive name on Windows.
    import base64
    name = base64.b32encode(bytes.fromhex(version)).decode("ascii").rstrip("=")
    return _directory(model_dir)/"sessions"/(name+".json")


def save_session(document: dict, model_dir: Path | str | None = None) -> str:
    """Atomically stage a content-addressed JSON artifact without activating it."""
    import tempfile
    version = session_hash(document)
    path = _session_path(version,model_dir)
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_text(json.dumps(document,allow_nan=False),encoding="utf-8")
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)
    return version


def read_session(version: str, model_dir: Path | str | None = None) -> dict:
    """Check the exact pinned artifact before inference or evaluation."""
    doc = json.loads(_session_path(version,model_dir).read_text(encoding="utf-8"))
    if not isinstance(doc,dict) or session_hash(doc)!=version:
        raise ModelRegistryError("Changed session model")
    return doc


def activate_session(version: str | None, model_dir: Path | str | None = None) -> None:
    """Select only independently evaluated models, or explicitly disable inference."""
    import tempfile
    path = _directory(model_dir)/"sessions"/"active"
    if version is None:
        path.unlink(missing_ok=True)
        return
    doc = read_session(version,model_dir)
    if doc.get("schema")!="session-v1" or doc.get("state")!="evaluated" or not doc.get("approved"):
        raise ModelRegistryError("No independently qualified heads")
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        tmp = Path(stream.name)
        stream.write(version.encode("ascii"))
    try:
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)


def active_session(model_dir: Path | str | None = None) -> tuple[str,dict] | None:
    """Never load a staged candidate or deserialize arbitrary Python for live predictions."""
    pointer = _directory(model_dir)/"sessions"/"active"
    if not pointer.is_file():
        return None
    version = pointer.read_text(encoding="ascii").strip()
    model = read_session(version,model_dir)
    if model.get("schema")!="session-v1" or model.get("state")!="evaluated" or not model.get("approved"):
        raise ModelRegistryError("Invalid active model")
    return version,model


def reserve_evaluation(dataset: str, candidate: str, model_dir: Path | str | None = None) -> None:
    """Pin one candidate to this local holdout. Replaying the identical candidate is allowed."""
    receipt = _session_path(dataset,model_dir).with_suffix(".pin")
    try:
        with receipt.open("x",encoding="ascii") as stream:
            stream.write(candidate)
    except FileExistsError:
        if receipt.read_text(encoding="ascii")!=candidate:
            raise ModelRegistryError("This holdout was already used for another candidate")
