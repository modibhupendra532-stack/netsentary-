"""Detector thresholds and score ranges. Defaults live here and settings.yaml can override them."""

import math
from copy import deepcopy


class TuningError(ValueError):
    """A threshold override was unknown or invalid."""


DEFAULTS: dict[str, dict] = {
    "general": {"cooldown_seconds": 300, "history_seconds": 900},
    "session": {"idle_gap_seconds": 1800},
    "port_scan": {"min_ports": 12, "max_probe_packets": 4, "max_probe_bytes": 512,
                  "min_repeated_ports": 3, "min_sources_per_port": 10,
                  "max_connect_packets": 8, "max_connect_bytes": 4096, "base_score": 72, "max_score": 95},
    "slow_scan": {"window_seconds": 86400, "min_distinct_ports": 30, "cooldown_seconds": 21600,
                  "base_score": 48, "max_score": 65},
    "udp_scan": {"min_ports": 12, "max_probe_packets": 4, "max_probe_bytes": 512,
                 "base_score": 60, "max_score": 90},
    "brute_force": {"min_attempts": 15, "max_attempt_bytes": 8192, "base_score": 74, "max_score": 95,
                    "min_exchange_packets": 3, "max_exchange_ms": 30000,
                    "service_ports": [21, 22, 23, 25, 110, 143, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986]},
    "c2_beaconing": {"min_sessions": 6, "min_interval_ms": 5000, "max_interval_ms": 180000,
                     "max_interval_cv": 0.12, "max_session_bytes": 2048, "base_score": 72, "max_score": 92},
    "dns_tunneling": {"min_queries": 16, "min_label_length": 24, "min_label_entropy": 3.2,
                      "min_distinct_labels": 12, "min_distinct_ratio": 0.65, "base_score": 78, "max_score": 95},
    "data_exfiltration": {"min_bytes": 8 * 1024**2, "baseline_multiplier": 4, "baseline_std_multiplier": 6,
                          "min_baseline_samples": 12, "min_upload_ratio": 8, "base_score": 80, "max_score": 97},
    "lateral_movement": {"min_peers": 4, "base_score": 76, "max_score": 95},
    "isolation_forest": {"base_score": 55},
}
LISTS = {"service_ports"}


def merged(overrides: dict | None) -> dict[str, dict]:
    """Return defaults with validated overrides applied. Raises TuningError on unknown or bad values."""
    result = deepcopy(DEFAULTS)
    if overrides is None:
        return result
    if not isinstance(overrides, dict):
        raise TuningError("'detection.thresholds' must be a mapping")
    for section, values in overrides.items():
        if section not in result or not isinstance(values, dict):
            raise TuningError(f"unknown threshold section '{section}'")
        for key, value in values.items():
            if key not in result[section]:
                raise TuningError(f"unknown threshold '{section}.{key}'")
            if key in LISTS:
                if (not isinstance(value, list) or not value
                        or not all(type(v) is int and 1 <= v <= 65535 for v in value)):
                    raise TuningError(f"'{section}.{key}' must be a non-empty list of ports")
                result[section][key] = sorted(set(value))
                continue
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise TuningError(f"'{section}.{key}' must be a positive number")
            if key in {"min_sessions", "min_repeated_ports", "min_sources_per_port"} and (
                    type(value) is not int or value < 2):
                raise TuningError(f"'{section}.{key}' must be an integer of at least two")
            result[section][key] = value
    for section, values in result.items():
        if "base_score" in values:
            base = values["base_score"]
            top = values.get("max_score", base)
            if not 1 <= base <= top <= 100:
                raise TuningError(f"'{section}' needs 1 <= base_score <= max_score <= 100")
    return result


current: dict[str, dict] = merged(None)


def configure(overrides: dict | None) -> None:
    """Replace the active thresholds. Called once at startup from the loaded settings."""
    values = merged(overrides)
    current.clear()
    current.update(values)


def score_for(kind: str, strength: float) -> float:
    """Scale a score from base_score to max_score as the observation passes the threshold.

    strength is observed / required. At 1x the score is base_score and at 8x or more it is max_score.
    """
    values = current[kind]
    base = float(values["base_score"])
    span = float(values.get("max_score", base)) - base
    if span <= 0 or not math.isfinite(strength) or strength <= 1:
        return base
    return round(base + span * min(1.0, math.log2(strength) / 3), 1)
