"""Causal detector-alert state shared by offline baselines and feature ablations."""

from bisect import bisect_left
from pathlib import Path

from netsentry.database import connect
from netsentry.forecast import POLICIES


RULE_STATE_WINDOWS = (1, 3, 5)


def rule_alert_times(database_path: Path | str, host_id: str) -> dict[str, list[int]]:
    """Return active detector event times for one host, excluding wall-clock insert times."""
    with connect(database_path) as db:
        rows = db.execute("""
            SELECT json_extract(a.evidence_json,'$[0].detector') AS risk,
                   CAST(json_extract(a.evidence_json,'$[0].window_end_ms') AS INTEGER) AS at_ms
            FROM alerts AS a
            JOIN feature_vectors AS f ON f.id=a.feature_vector_id
            JOIN correlated_events AS c ON c.id=f.correlated_event_id
            JOIN network_events AS n ON n.id=c.network_event_id
            WHERE n.host_id=?
              AND json_extract(a.evidence_json,'$[0].source')='netsentry.detect.v1'
              AND json_extract(a.evidence_json,'$[0].state')='active'
            ORDER BY at_ms
        """, (host_id,))
        result = {risk: [] for risk in POLICIES}
        for row in rows:
            if row["risk"] in result and row["at_ms"] is not None:
                result[row["risk"]].append(int(row["at_ms"]))
    return result


def rule_state_features(inputs: dict, timestamp: int,
                        alerts_by_risk: dict[str, list[int]],
                        window_ms: int) -> dict:
    """Copy inputs and add per-risk alert counts over windows strictly before timestamp."""
    if type(timestamp) is not int or type(window_ms) is not int or window_ms <= 0:
        raise ValueError("timestamp and window_ms must be integers; window_ms must be positive")
    features = dict(inputs)
    for risk in POLICIES:
        times = alerts_by_risk.get(risk, [])
        end = bisect_left(times, timestamp)
        # An explicit missing marker avoids treating a quiet period as a new alert.
        age = timestamp-times[end-1] if end else None
        if age is not None and age<=max(RULE_STATE_WINDOWS)*window_ms:
            features[f"rule_alert_age_ms_{risk}"] = age
        else:
            features[f"rule_alert_age_missing_{risk}"] = 1
        for windows in RULE_STATE_WINDOWS:
            start = bisect_left(times, timestamp - windows * window_ms)
            features[f"rule_alert_count_{risk}_previous_{windows}_windows"] = end - start
    return features


def persistence_predictions(timestamps: list[int], alert_times: list[int],
                            window_ms: int) -> list[int]:
    """Predict an alert only when one for the same risk occurred in [t-window, t)."""
    if type(window_ms) is not int or window_ms <= 0:
        raise ValueError("window_ms must be a positive integer")
    ordered = sorted(alert_times)
    return [
        int(bisect_left(ordered, timestamp) > bisect_left(ordered, timestamp - window_ms))
        for timestamp in timestamps
    ]
