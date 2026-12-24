"""Score NetSentry's observed detections and primary horizon forecasts at their feature anchors."""

import json
import logging
import math
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from time import time_ns

from .database import connect, write_transaction
from .forecast import MODEL_VERSION, POLICIES, classify
from .settings import load_settings
from .severity import severity_for
from .storage import RISK_SOURCE, split_risk_evidence

LOG = logging.getLogger(__name__)
DEFAULT_WEIGHTS = {"rule": 40.0, "anomaly": 30.0, "forecast": 30.0}


class RiskError(RuntimeError):
    """Risk scoring failed without committing a partial assessment."""


@dataclass
class RiskStats:
    """Counts of scored feature anchors and persisted alert changes."""

    anchors: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    withdrawn: int = 0


def _number(value: float, maximum: int) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError("Invalid risk component")
    return float(value)


def calculate_risk(rule_score: float | None, anomaly_score: float | None,
                   forecast_probability: float | None,
                   weights: dict[str, float] | None = None) -> float | None:
    """Combine rule points (0-100) and model values (0-1), weighting only measured inputs."""
    weights = DEFAULT_WEIGHTS if weights is None else weights
    values = {"rule": rule_score, "anomaly": anomaly_score, "forecast": forecast_probability}
    total = weight = 0.0
    for source, value in values.items():
        if value is not None:
            maximum = 100 if source == "rule" else 1
            points = _number(value, maximum) * (100 / maximum)
            weight += weights[source]
            total += weights[source] * points
    return round(total / weight, 6) if weight else None


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


@dataclass(frozen=True)
class Signal:
    """One contributing source, with its original alert or forecast ID."""

    id: int
    name: str
    value: float
    reason: str


def _risk_inputs(db: sqlite3.Connection) -> tuple[dict[int, list[sqlite3.Row]], dict[int, sqlite3.Row]]:
    """Read detector evidence and forecast-only alerts in a single ordered pass."""
    rows = db.execute("""SELECT a.*,f.window_end_ms,json_extract(a.evidence_json,'$[0].source') AS source
        FROM alerts a JOIN feature_vectors f ON f.id=a.feature_vector_id
        WHERE source=? OR (source='netsentry.detect.v1'
        AND json_extract(a.evidence_json,'$[0].state')='active') ORDER BY a.id""", (RISK_SOURCE,))
    result: dict[int, list[sqlite3.Row]] = {}
    standalone = {}
    for row in rows:
        if row["source"] == RISK_SOURCE:
            standalone[row["feature_vector_id"]] = row
        else:
            result.setdefault(row["feature_vector_id"], []).append(row)
    return result, standalone


def _primary_forecasts(db: sqlite3.Connection) -> dict[int, Signal]:
    """Read active primary 10-minute forecasts for the same anchor time and recheck their gates."""
    rows = db.execute("""SELECT p.* FROM forecasts p JOIN feature_vectors f ON f.id=p.feature_vector_id
        WHERE p.kind='horizon_risk' AND p.horizon_seconds=600 AND p.status='active'
        AND p.model_version=? AND p.issued_at_ms=f.window_end_ms
        AND json_type(p.details_json,'$.is_primary')='true' ORDER BY p.id""", (MODEL_VERSION,))
    result = {}
    for row in rows:
        details = json.loads(row["details_json"])
        fid, risk, probability = row["feature_vector_id"], row["class_name"], row["probability"]
        signals = details["signals"]
        if (risk not in POLICIES or not isinstance(signals, list)
                or not all(isinstance(s, str) and s for s in signals)
                or details["as_of_ms"] != row["issued_at_ms"]
                or classify(risk, probability, signals)[0] != "active" or fid in result):
            raise RiskError("Inconsistent primary forecast. Rerun forecasting before scoring.")
        reason = (f"10-minute forecast {risk} has model probability {probability:.2%} "
                  f"with {len(set(signals))} distinct signals.")
        result[fid] = Signal(row["id"], risk, probability, reason)
    return result


def _detection_signal(row: sqlite3.Row, evidence: list[dict], raw: dict) -> tuple[str, Signal]:
    """Use the persisted rule score or measured Isolation Forest score for this alert."""
    head = evidence[0]
    if head["feature_vector_id"] != row["feature_vector_id"] or head["window_end_ms"] != row["window_end_ms"]:
        raise RiskError("Stale detection evidence. Rerun detection before scoring.")
    name, aid = head["detector"], row["id"]
    if name == "isolation_forest":
        metrics = {entry["metric"]: entry["value"] for entry in evidence[1:]}
        value = _number(metrics["isolation_score"], 1)
        return "anomaly", Signal(aid, name, value, f"Isolation Forest measured {value:.4f}.")
    value = _number(raw["score"], 100)
    measurement = evidence[1]
    reason = (f"{raw['explanation']} Rule {name} scored {value:g}/100 "
              f"({measurement['metric']}={measurement['value']}).")
    return "rule", Signal(aid, name, value, reason)


@dataclass
class _Changes:
    """Compute explanations outside the SQLite write lock, keeping only changed rows."""

    stats: RiskStats = field(default_factory=RiskStats)
    inserts: list[tuple] = field(default_factory=list)
    updates: list[tuple] = field(default_factory=list)
    withdrawals: list[tuple] = field(default_factory=list)

    def apply(self, db: sqlite3.Connection) -> None:
        """Publish the verified assessment set in the caller's transaction."""
        db.executemany("""INSERT INTO alerts(feature_vector_id,created_at_ms,title,primary_forecast_id,
            risk_score,severity,explanation,evidence_json) VALUES(?,?,?,?,?,?,?,?)""", self.inserts)
        db.executemany("""UPDATE alerts SET title=?,primary_forecast_id=?,risk_score=?,severity=?,
            explanation=?,evidence_json=? WHERE id=?""", self.updates)
        db.executemany("""UPDATE alerts SET primary_forecast_id=NULL,risk_score=0,severity='low',
            explanation=?,evidence_json=? WHERE id=?""", self.withdrawals)


def _plan_anchor(changes: _Changes, fid: int, alerts: list[sqlite3.Row],
                 forecast: Signal | None, standalone: sqlite3.Row | None,
                 weights: dict[str, float]) -> None:
    """Update original detection alerts, or maintain a single forecast-only alert at this anchor."""
    stats = changes.stats
    sources: dict[str, Signal] = {}
    targets = []
    for row in alerts:
        evidence, prior = split_risk_evidence(json.loads(row["evidence_json"]))
        raw = prior["detector_input"] if prior else {"score": row["risk_score"], "explanation": row["explanation"]}
        channel, signal = _detection_signal(row, evidence, raw)
        if channel not in sources or signal.value > sources[channel].value:
            sources[channel] = signal
        targets.append((row, evidence, raw))
    if forecast:
        sources["forecast"] = forecast
    if sources:
        values = {key: signal.value for key, signal in sources.items()}
        score = calculate_risk(values.get("rule"), values.get("anomaly"),
                               values.get("forecast"), weights)
        assert score is not None
        severity = severity_for(score)
        total_weight = sum(weights[key] for key in sources)
        components = {key: {"id": s.id, "name": s.name, "value": s.value,
                            "effective_weight": weights[key] / total_weight} for key, s in sources.items()}
        reasons = " ".join(sources[key].reason for key in weights if key in sources)
        parts = ", ".join(f"{key} {weights[key] / total_weight:.1%}" for key in weights if key in sources)
        explanation = f"{reasons} Applied weights ({parts}) give {score:g}/100 ({severity})."
        header = {"source": RISK_SOURCE, "state": "active", "components": components}
        primary = forecast.id if forecast else None
        if not alerts:
            targets.append((standalone, [], None))
        stats.anchors += 1
        for old, evidence, raw in targets:
            meta = dict(header)
            if raw is not None:
                meta["detector_input"] = raw
            payload = _json([*evidence, meta])
            title = old["title"] if raw is not None else f"Forecast risk: {forecast.name}"
            fields = (title, primary, score, severity, explanation, payload)
            if old is None:
                changes.inserts.append((fid, time_ns() // 1_000_000, *fields))
                stats.inserted += 1
            elif tuple(old[k] for k in ("title", "primary_forecast_id", "risk_score", "severity",
                                        "explanation", "evidence_json")) != fields:
                changes.updates.append((*fields, old["id"]))
                stats.updated += 1
            else:
                stats.unchanged += 1
    if standalone is not None and (alerts or not forecast):
        evidence = json.loads(standalone["evidence_json"])
        if evidence[0]["state"] == "active":
            evidence[0]["state"] = "withdrawn"
            reason = ("Assessment is now attached to the detection alert." if alerts
                      else "The primary horizon forecast is no longer active at this anchor.")
            changes.withdrawals.append((reason, _json(evidence), standalone["id"]))
            stats.withdrawn += 1


def _plan(db: sqlite3.Connection, weights: dict[str, float]) -> _Changes:
    """Validate and score a single consistent snapshot."""
    alerts, standalone = _risk_inputs(db)
    primary = _primary_forecasts(db)
    changes = _Changes()
    for fid in sorted(alerts.keys() | primary.keys() | standalone.keys()):
        _plan_anchor(changes, fid, alerts.get(fid, []), primary.get(fid),
                     standalone.get(fid), weights)
    return changes


def run_risk_scoring(database_path: str | Path, weights: dict[str, float] | None = None) -> RiskStats:
    """Atomically score saved detections and forecasts, preserving alert IDs on replay."""
    try:
        weights = load_settings().risk.weights if weights is None else weights
        with connect(database_path) as db:
            with db:
                db.execute("BEGIN")
                revision = db.execute("PRAGMA data_version").fetchone()[0]
                changes = _plan(db, weights)
            if changes.inserts or changes.updates or changes.withdrawals:
                with write_transaction(db):
                    db.execute("BEGIN IMMEDIATE")
                    if db.execute("PRAGMA data_version").fetchone()[0] != revision:
                        changes = _plan(db, weights)
                    changes.apply(db)
            return changes.stats
    except RiskError:
        LOG.error("Inconsistent persisted risk inputs")
        raise
    except (sqlite3.Error, KeyError, TypeError, ValueError, IndexError, ArithmeticError) as exc:
        LOG.error("Risk scoring failed (%s)", type(exc).__name__)
        raise RiskError("Could not score saved detection and forecast evidence.") from None
