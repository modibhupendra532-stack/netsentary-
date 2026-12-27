"""Load and validate NetSentry's typed YAML configuration."""

import os
import math
from ipaddress import ip_address
from dataclasses import MISSING, dataclass, field, fields
from pathlib import Path
from typing import TypeVar

import yaml

from .tuning import TuningError, merged


DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "settings.yaml"
T = TypeVar("T")


class SettingsError(ValueError):
    """Configuration could not be loaded or validated."""


@dataclass(frozen=True)
class AppSettings:
    name: str
    environment: str


@dataclass(frozen=True)
class DatabaseSettings:
    path: Path


@dataclass(frozen=True)
class CaptureSettings:
    enabled: bool
    interface: str | None
    queue_capacity: int
    store_payload: bool
    burst_reserve: int = field(default_factory=int, metadata={"allow_zero": True})

    @property
    def queue_limit(self) -> int:
        """Keep normal and reserve slots in one ordered, lazily allocated FIFO."""
        return self.queue_capacity + self.burst_reserve

    def __post_init__(self) -> None:
        """Reject unsafe capture settings for YAML and programmatic callers."""
        if not 1 <= self.queue_capacity <= 5000:
            raise SettingsError("'capture.queue_capacity' must be between 1 and 5000")
        if type(self.burst_reserve) is not int or not 0 <= self.burst_reserve <= 32768:
            raise SettingsError("'capture.burst_reserve' must be between 0 and 32768")
        if self.store_payload:
            raise SettingsError("'capture.store_payload' must be false")


@dataclass(frozen=True)
class HostSettings:
    enabled: bool
    interval_seconds: int
    discovery_interval_ms: int = field(default_factory=lambda: 500)

    def __post_init__(self) -> None:
        if type(self.discovery_interval_ms) is not int or not 100 <= self.discovery_interval_ms <= 60_000:
            raise SettingsError("'host_collection.discovery_interval_ms' must be between 100 and 60000")


@dataclass(frozen=True)
class CorrelationSettings:
    window_seconds: int


@dataclass(frozen=True)
class DetectionSettings:
    enabled: bool
    rules_enabled: bool
    anomaly_model_enabled: bool
    thresholds: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Reject unknown or invalid detector thresholds when the configuration loads."""
        try:
            merged(self.thresholds)
        except TuningError as exc:
            raise SettingsError(str(exc)) from None


@dataclass(frozen=True)
class RiskSettings:
    weights: dict[str, float] = field(default_factory=lambda: {
        "rule": 40.0, "anomaly": 30.0, "forecast": 30.0,
    })

    def __post_init__(self) -> None:
        if not isinstance(self.weights, dict):
            raise SettingsError("risk.weights must be an object")
        allowed = {"rule", "anomaly", "forecast"}
        unknown = set(self.weights) - allowed
        if unknown:
            raise SettingsError("Unknown risk weight(s): " + ", ".join(sorted(unknown)))
        for value in self.weights.values():
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise SettingsError("Risk weights must be non-negative numbers")
        if sum(self.weights.values()) <= 0:
            raise SettingsError("Risk weights must have a positive sum")


@dataclass(frozen=True)
class ForecastSettings:
    enabled: bool
    sequence_length: int
    horizon_seconds: int
    asset_sensitivity: dict[str, dict[str, int]] = field(default_factory=dict)
    live_interval_seconds: int = 30
    model_dir: Path = field(default_factory=lambda: Path("data/models"))
    retrain_minutes: int = 60

    def __post_init__(self) -> None:
        """Validate host-specific impact overrides and the fixed forecast horizon."""
        if self.horizon_seconds != 600:
            raise SettingsError("'forecasting.horizon_seconds' must be 600")
        if type(self.live_interval_seconds) is not int or not 5 <= self.live_interval_seconds <= 3600:
            raise SettingsError("'forecasting.live_interval_seconds' must be between 5 and 3600")
        if type(self.retrain_minutes) is not int or self.retrain_minutes <= 0:
            raise SettingsError("forecasting.retrain_minutes must be a positive integer")
        if not isinstance(self.asset_sensitivity, dict):
            raise SettingsError("'forecasting.asset_sensitivity' must map hosts to risk scores")
        for host, risks in self.asset_sensitivity.items():
            if not isinstance(host, str) or not isinstance(risks, dict) or any(
                not isinstance(key, str) or type(value) is not int or not 0 <= value <= 100
                for key, value in risks.items()
            ):
                raise SettingsError("Asset sensitivity scores must be integers between 0 and 100")


@dataclass(frozen=True)
class PreventionSettings:
    mode: str
    require_approval: bool
    auto_approve_peers: list[str] = field(default_factory=list)
    protected_peers: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Accept only explicit host addresses for unattended soft controls."""
        if self.mode not in {"monitor-only", "soft", "hard"} or type(self.require_approval) is not bool:
            raise SettingsError("Invalid prevention policy")
        for name in ("auto_approve_peers", "protected_peers"):
            values = getattr(self, name)
            try:
                if not isinstance(values, list) or any(not isinstance(v,str) or "%" in v for v in values):
                    raise ValueError
                addresses = [ip_address(v) for v in values]
                peers = sorted({str(getattr(ip,"ipv4_mapped",None) or ip) for ip in addresses})
            except ValueError:
                raise SettingsError(f"'prevention.{name}' must list individual IP addresses") from None
            object.__setattr__(self, name, peers)
        if set(self.protected_peers).intersection(self.auto_approve_peers):
            raise SettingsError("Protected peers cannot be auto-approved")


@dataclass(frozen=True)
class DashboardSettings:
    host: str
    port: int
    refresh_seconds: int


@dataclass(frozen=True)
class LoggingSettings:
    level: str


@dataclass(frozen=True)
class LearningSettings:
    """Passive, dedicated collector defaults. Learning is started explicitly."""

    interface: str = field(default_factory=lambda: "Wi-Fi")
    sample_seconds: int = field(default_factory=lambda: 5)
    target_days: int = field(default_factory=lambda: 15)
    reserve_mb: int = field(default_factory=lambda: 2048)

    def __post_init__(self) -> None:
        if not 1 <= self.sample_seconds <= 10 or not 7 <= self.target_days <= 30:
            raise SettingsError("Learning needs a 1–10 second sample interval and 7–30 target days")
        if "," in self.interface or self.reserve_mb < 256:
            raise SettingsError("Learning needs one interface and at least 256 MB of disk reserve")


@dataclass(frozen=True)
class EndpointSettings:
    """Opt-in, read-only local endpoint monitoring."""

    poll_seconds: int = field(default_factory=lambda: 15)
    lookback_hours: int = field(default_factory=lambda: 24)
    retention_days: int = field(default_factory=lambda: 30)
    sysmon: bool = field(default_factory=lambda: True)

    def __post_init__(self) -> None:
        if not 5 <= self.poll_seconds <= 300 or not 1 <= self.retention_days <= 90:
            raise SettingsError("Endpoint polling needs 5–300 seconds and retention of 1–90 days")
        if not 1 <= self.lookback_hours <= min(720, self.retention_days*24):
            raise SettingsError("Endpoint lookback must fit within retention and 720 hours")


@dataclass(frozen=True)
class Settings:
    app: AppSettings
    database: DatabaseSettings
    capture: CaptureSettings
    host_collection: HostSettings
    correlation: CorrelationSettings
    detection: DetectionSettings
    forecasting: ForecastSettings
    risk: RiskSettings
    prevention: PreventionSettings
    dashboard: DashboardSettings
    logging: LoggingSettings
    learning: LearningSettings = field(default_factory=LearningSettings)
    endpoint: EndpointSettings = field(default_factory=EndpointSettings)


def _section(document: dict, name: str, model: type[T], config_dir: Path) -> T:
    if name not in document:
        raise SettingsError(f"missing required section '{name}'")
    raw = document[name]
    if not isinstance(raw, dict):
        raise SettingsError(f"'{name}' must be a mapping")
    values = {}
    for field in fields(model):
        key = f"{name}.{field.name}"
        if field.name not in raw:
            if field.default_factory is not MISSING:
                continue
            raise SettingsError(f"missing required field '{key}'")
        value = raw[field.name]
        kind = field.type
        if kind == (str | None):
            if value is None:
                values[field.name] = None
                continue
            kind = str
        if kind in (str, Path):
            if not isinstance(value, str) or not value.strip():
                raise SettingsError(f"'{key}' must be a non-empty string")
            value = value.strip()
            if kind is Path:
                value = (config_dir / Path(value).expanduser()).resolve()
        elif kind is bool and type(value) is not bool:
            raise SettingsError(f"'{key}' must be true or false")
        elif kind is int:
            if field.metadata.get("allow_zero"):
                if type(value) is not int or value < 0:
                    raise SettingsError(f"'{key}' must be a non-negative integer")
            elif type(value) is not int or value <= 0:
                raise SettingsError(f"'{key}' must be a positive integer")
        values[field.name] = value
    unknown = raw.keys() - values.keys()
    if unknown:
        raise SettingsError(f"unknown field(s) in '{name}': {', '.join(map(str, unknown))}")
    return model(**values)


class _StrictLoader(yaml.SafeLoader):
    """Reject repeated keys before they silently replace a security setting."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise SettingsError("Duplicate configuration key")
        return mapping


def load_settings(path: str | Path | None = None) -> Settings:
    """Explicit path takes precedence over NETSENTRY_CONFIG and the project default."""
    config_file = Path(path or os.environ.get("NETSENTRY_CONFIG") or DEFAULT_CONFIG).expanduser()
    try:
        if config_file.stat().st_size > 256*1024:
            raise SettingsError("Configuration exceeds 256 KiB")
        document = yaml.load(config_file.read_text(encoding="utf-8-sig"), Loader=_StrictLoader)
    except FileNotFoundError as exc:
        raise SettingsError(f"Configuration file not found: {config_file}") from exc
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
        raise SettingsError(f"Cannot read configuration {config_file}") from exc

    try:
        if not isinstance(document, dict):
            raise SettingsError("top level must be a mapping")
        document.setdefault("risk", {})
        document.setdefault("learning", {})
        document.setdefault("endpoint", {})
        sections = {field.name: _section(document, field.name, field.type, config_file.parent)
                    for field in fields(Settings)}
        unknown = document.keys() - sections.keys()
        if unknown:
            raise SettingsError(f"unknown section(s): {', '.join(map(str, unknown))}")
        result = Settings(**sections)
        if result.dashboard.host not in ("localhost","127.0.0.1","::1"):
            raise SettingsError("Dashboard host must be loopback")
        if result.dashboard.refresh_seconds > 3600 or result.forecasting.sequence_length > 10000:
            raise SettingsError("Dashboard or forecast resource limit exceeded")
        if result.dashboard.port > 65535:
            raise SettingsError("'dashboard.port' must be between 1 and 65535")
        if result.prevention.mode not in {"monitor-only", "soft", "hard"}:
            raise SettingsError("'prevention.mode' must be monitor-only, soft or hard")
        if result.logging.level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise SettingsError("'logging.level' must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        return result
    except SettingsError as exc:
        raise SettingsError(f"{config_file}: {exc}") from exc
