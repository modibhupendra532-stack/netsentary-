"""Fit chronological random forests on recorded telemetry and forecast at each host's latest anchor."""

import hashlib
import json
import logging
import math
import sqlite3
import time
from bisect import bisect_right
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from itertools import groupby
from pathlib import Path
from statistics import mean, pstdev
from threading import Lock

from . import tuning
from .database import connect, write_transaction
from .detect import ADMIN_PORTS, _zone
from .features import SCHEMA_VERSION

LOG = logging.getLogger(__name__)
MODEL_VERSION = "netsentry.forecast.rf.v1"
HORIZON_MS = 600_000
MIN_EXAMPLES = 16
_FIT_CACHE_SIZE = 16
_FIT_CACHE: OrderedDict[str, tuple[object, object]] = OrderedDict()
_FIT_CACHE_LOCK = Lock()


class ForecastError(RuntimeError):
    """A forecast could not be produced consistently."""


@dataclass(frozen=True)
class Policy:
    """Probability gate, evidence gate, impact and number of distinct signal families."""

    probability: float
    minimum: int
    impact: int
    families: int


POLICIES = {
    "port_scan": Policy(.60, 2, 45, 5),
    "c2_beaconing": Policy(.70, 3, 70, 5),
    "dns_tunneling": Policy(.70, 3, 70, 5),
    "data_exfiltration": Policy(.75, 3, 95, 6),
    "lateral_movement": Policy(.70, 3, 85, 6),
    "credential_stuffing": Policy(.70, 3, 75, 5),
    "privilege_escalation": Policy(.75, 3, 90, 5),
    "brute_force": Policy(.70, 3, 75, 5),
}


@dataclass(frozen=True)
class Recording:
    """A fully annotated interval. Only listed risks have known negatives."""

    host: str
    start: int
    end: int
    times: dict[str, tuple[int, ...]]

    def target(self, risk: str, at: int, horizon_ms: int = HORIZON_MS) -> int | None:
        """Label (at, at + horizon], or abstain outside complete coverage."""
        if (type(horizon_ms) is not int or horizon_ms <= 0
                or risk not in self.times or at < self.start or at + horizon_ms > self.end):
            return None
        events = self.times[risk]
        index = bisect_right(events, at)
        return int(index < len(events) and events[index] <= at + horizon_ms)


def load_recordings(path: Path) -> list[Recording]:
    """Read explicit, per-host ground truth and reject overlapping or invalid coverage."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))["recordings"]
        if not isinstance(raw, list):
            raise ValueError
        records = []
        for item in raw:
            host, start, end = item["host_id"], item["start_ms"], item["end_ms"]
            risks, events = item["observed_risks"], item["events"]
            if (not isinstance(host, str) or not host.strip() or type(start) is not int
                    or type(end) is not int or not 0 <= start < end or not isinstance(risks, list)
                    or not risks or len(set(risks)) != len(risks) or not set(risks) <= POLICIES.keys()
                    or not isinstance(events, list)):
                raise ValueError
            times: dict[str, list[int]] = {risk: [] for risk in risks}
            for event in events:
                at = event["at_ms"]
                if type(at) is not int or not start <= at <= end:
                    raise ValueError
                times[event["risk"]].append(at)
            records.append(Recording(host, start, end, {k: tuple(sorted(v)) for k, v in times.items()}))
        records.sort(key=lambda rec: (rec.host, rec.start))
        if any(a.host == b.host and b.start <= a.end for a, b in zip(records, records[1:])):
            raise ValueError
        return records
    except (OSError, UnicodeError, KeyError, TypeError, ValueError) as exc:
        LOG.error("Invalid forecasting annotations (%s)", type(exc).__name__)
        raise ForecastError("Cannot read forecasting labels. Check recording coverage, times and risk names.") from None


@dataclass(frozen=True)
class Flow:
    """Observed flow context used only up to the forecast anchor."""

    at: int
    kind: str
    direction: str | None
    peer: str
    zone: str
    port: int | None
    sport: int | None
    proto: str
    size: int
    syn: bool
    ack: bool = False


@dataclass
class Anchor:
    """Model inputs, target timestamp and observed evidence for one host window."""

    fid: int
    at: int
    start: int
    first: int
    kind: str
    inputs: dict[str, float | str]
    signals: dict[str, list[str]] = field(default_factory=dict)


def _evidence(flows: list[Flow], data: dict) -> dict[str, list[str]]:
    """Count distinct measurable signals. Absent authentication or privilege telemetry contributes none."""
    net, dns = data["network"], data["dns"]
    outgoing = [f for f in flows if f.direction == "outbound"]
    end = flows[-1]
    peer = [f for f in outgoing if f.peer == end.peer]
    ports = [f.port for f in peer if f.syn and f.port is not None]
    external = end.direction == "outbound" and end.zone == "external"
    sessions = [f for f in peer if f.syn and f.port == end.port and f.sport is not None]
    gaps = [b.at - a.at for a, b in zip(sessions, sessions[1:])]
    internal_admin = [f for f in outgoing if f.zone == "internal" and f.proto == "TCP" and f.port in ADMIN_PORTS]
    tx = sum(f.size for f in peer)
    login = tuning.current["brute_force"]
    service = end.sport if end.direction=="inbound" else end.port
    attempts = [f for f in flows if f.direction==end.direction and f.peer==end.peer
                and f.direction in ("inbound","outbound") and f.proto=="TCP" and f.syn and not f.ack
                and (f.sport if f.direction=="inbound" else f.port)==service
                and service in login["service_ports"] and f.sport and f.port
                and 0<f.size<=login["max_attempt_bytes"] and 0<=end.at-f.at<60000]
    clients = {f.port if f.direction=="inbound" else f.sport for f in attempts}
    eligible = bool(attempts and attempts[-1] is end and len(clients)>=login["min_attempts"])
    rx = sum(f.size for f in flows if f.direction == "inbound" and f.peer == end.peer)
    baseline = data["baseline"].get("byte_count") or {}
    beacon = tuning.current["c2_beaconing"]
    regular = (len(gaps) >= 4 and beacon["min_interval_ms"] <= mean(gaps) <= beacon["max_interval_ms"]
               and pstdev(gaps) <= beacon["max_interval_cv"] * mean(gaps))
    flags = {
        "brute_force": {"distinct_login_openings": eligible,
                        "small_login_flows": eligible and all(f.size<=1024 for f in attempts),
                        "concentrated_login_activity": eligible and len(attempts)*4>=len(flows)*3,
                        "rapid_login_openings": eligible and end.at-attempts[0].at<=10000,
                        "sustained_login_openings": eligible and len({f.at//10000 for f in attempts})>=3},
        "port_scan": {"many_destination_ports": len(set(ports)) >= tuning.current["port_scan"]["min_ports"],
                      "rapid_connections": len(ports) >= tuning.current["port_scan"]["min_ports"] and max(f.at for f in peer) - min(f.at for f in peer) <= 10000,
                      "sequential_ports": len(ports) >= 5 and all(b-a == 1 for a,b in zip(ports[-5:], ports[-4:]))},
        "c2_beaconing": {"repeated_external_connections": external and len({f.sport for f in sessions}) >= 5,
                         "regular_intervals": external and regular,
                         "small_sessions": external and len(sessions) >= 5 and max(f.size for f in sessions) <= 2048},
        "dns_tunneling": {"high_query_volume": (dns.get("query_count") or 0) >= tuning.current["dns_tunneling"]["min_queries"],
                          "many_domains": (dns.get("unique_domain_count") or 0) >= 12,
                          "long_queries": (dns.get("mean_query_length_chars") or 0) >= 48},
        "data_exfiltration": {"large_external_transfer": external and tx >= tuning.current["data_exfiltration"]["min_bytes"],
                              "outbound_asymmetry": external and tx > 0 and tx >= 8 * max(1, rx),
                              "above_host_baseline": external and (baseline.get("samples") or 0) >= 12
                              and baseline.get("mean") is not None and baseline.get("std") is not None
                              and net["byte_count"] > baseline["mean"] + 6 * baseline["std"]},
        "lateral_movement": {"internal_admin_service": bool(internal_admin),
                             "multiple_internal_admin_peers": len({f.peer for f in internal_admin}) >= 3,
                             "repeated_admin_connections": len({(f.peer, f.sport) for f in internal_admin if f.syn}) >= 5},
    }
    return {risk: [name for name, observed in items.items() if observed] for risk, items in flags.items()}


def _anchors(db: sqlite3.Connection, length: int, live: bool = False,
             latest_only: bool = False, host_filter: str | None = None) -> dict[str, list[Anchor]]:
    """Build positional event histories in capture order, resetting after collection gaps."""
    rows = db.execute("""SELECT f.id,f.window_start_ms,f.window_end_ms,f.features_json,c.id AS cid,
        c.observed_at_ms,n.last_seen_ms,n.host_id,n.direction,n.src_ip,n.dst_ip,n.src_port,n.dst_port,
        n.protocol,n.byte_count,n.tcp_flags FROM feature_vectors f
        JOIN correlated_events c ON c.id=f.correlated_event_id JOIN network_events n ON n.id=c.network_event_id
        WHERE f.schema_version=? AND (? IS NULL OR n.host_id=?)
        ORDER BY n.host_id,f.window_end_ms,n.id,f.id""", (SCHEMA_VERSION, host_filter, host_filter))
    result = {}
    skipped = 0
    for host, group in groupby(rows, key=lambda r: r["host_id"]):
        history: deque[Flow] = deque(maxlen=length)
        anchors = []
        host_rows = list(group)
        if latest_only:
            host_rows = host_rows[-length:]
        for row in host_rows:
            at = row["window_end_ms"]
            data = json.loads(row["features_json"])
            sequence = data.get("sequence") if isinstance(data, dict) else None
            event_ids = sequence.get("event_ids") if isinstance(sequence, dict) else None
            event_types = sequence.get("event_types") if isinstance(sequence, dict) else None
            kind = event_types[-1] if isinstance(event_types, list) and event_types else None
            problem = None
            if (at != row["observed_at_ms"] or at != row["last_seen_ms"]
                    or not isinstance(event_ids, list) or not event_ids or event_ids[-1] != row["cid"]):
                problem = "Stale feature anchor"
            elif not isinstance(kind, str) or not kind:
                problem = "Missing event type"
            if problem:
                if not live:
                    raise ForecastError(f"{problem}. Rebuild features before forecasting.")
                # Training pairs must never bridge a stale sequence.
                history.clear()
                anchors.clear()
                skipped += 1
                continue
            if history and at - history[-1].at > HORIZON_MS:
                history.clear()
            inbound = row["direction"] == "inbound"
            peer = row["src_ip"] if inbound else row["dst_ip"]
            history.append(Flow(at, kind, row["direction"], peer, _zone(peer),
                                row["src_port"] if inbound else row["dst_port"],
                                row["dst_port"] if inbound else row["src_port"], row["protocol"],
                                row["byte_count"], row["protocol"] == "TCP" and bool((row["tcp_flags"] or 0) & 2),
                                bool((row["tcp_flags"] or 0) & 16)))
            if len(history) < length:
                continue
            inputs: dict[str, float | str] = {}
            for lag, flow in enumerate(reversed(history)):
                inputs[f"event_{lag}"] = flow.kind
                inputs[f"age_ms_{lag}"] = at - flow.at
            groups = {"network": data["network"], "dns": data["dns"], "process": {
                k: data["process"].get(k) for k in ("cpu_percent", "rss_bytes", "socket_count")},
                "interval": data["network"]["interval_ms"]}
            for group_name, values in groups.items():
                for key, value in values.items():
                    if key == "interval_ms":
                        continue
                    if value is None:
                        inputs[f"{group_name}.{key}.missing"] = 1
                    elif type(value) in (float, int) and math.isfinite(value):
                        inputs[f"{group_name}.{key}"] = value
                    else:
                        raise ForecastError("Invalid numeric feature. Rebuild features before forecasting.")
            visible = [f for f in history if f.at > row["window_start_ms"] or f.at == at]
            anchors.append(Anchor(row["id"], at, row["window_start_ms"], history[0].at, kind, inputs,
                                  _evidence(visible, data)))
        result[host] = anchors if len(history) == length else []
    if live and skipped:
        LOG.warning("Skipped %d stale feature vectors during live forecast", skipped)
    return result


def chronological_recording_split(recordings: list[Recording],
                                  horizon_ms: int = HORIZON_MS) -> tuple[list[Recording], list[Recording], int, int]:
    """Split recordings in time and return (train,test,train_cutoff,test_start)."""
    if type(horizon_ms) is not int or horizon_ms <= 0:
        raise ValueError("Forecast horizon must be a positive number of milliseconds")
    ordered = sorted(recordings, key=lambda rec: (rec.start, rec.end))
    if len(ordered) < 2:
        raise ValueError("Need at least two chronological recordings")
    last_end: dict[str, int] = {}
    for rec in ordered:
        if rec.host in last_end and rec.start <= last_end[rec.host]:
            raise ValueError("Recording intervals overlap")
        last_end[rec.host] = rec.end
    midpoint = max(1, len(ordered) // 2)
    train, test = ordered[:midpoint], ordered[midpoint:]
    train_cutoff = max(rec.end for rec in train)
    test_start = min(rec.start for rec in test)
    if test_start <= train_cutoff:
        raise ValueError("Chronological split overlaps in time")
    for rec in train:
        if rec.end + horizon_ms > test_start:
            raise ValueError("Training and test label horizons overlap")
    return train, test, train_cutoff, test_start


def labelled_training_examples(rows: list[Anchor], recordings: list[Recording],
                               risk: str, host: str,
                               horizon_ms: int = HORIZON_MS) -> list[tuple[Anchor, int]]:
    """Use the existing Recording.target horizon labels for one risk."""
    if risk not in POLICIES:
        raise ValueError("Unknown forecast risk")
    examples = []
    for row in rows:
        for record in recordings:
            if record.host != host:
                continue
            label = record.target(risk, row.at, horizon_ms)
            if label is not None:
                examples.append((row, label))
                break
    return examples

def classify(risk: str, probability: float, signals: list[str], sensitivity: int = 40) -> tuple[str, float]:
    """Gate on probability first, then distinct evidence. Return status and priority on a 0-100 scale."""
    policy = POLICIES[risk]
    if not 0 <= probability <= 1 or not 0 <= sensitivity <= 100:
        raise ValueError("Invalid forecast probability or sensitivity")
    count = len(set(signals))
    strength = min(1.0, count / policy.families)
    score = 50 * probability + .25 * policy.impact + 15 * strength + .10 * sensitivity
    if probability < policy.probability:
        return "below-threshold", score
    return ("active" if count >= policy.minimum else "watchlist"), score


@dataclass
class Prediction:
    """One independent model result, with context suitable for a stored audit record."""

    kind: str
    name: str
    probability: float
    status: str
    details: dict


def rank_primary(predictions: list[Prediction]) -> None:
    """Choose a single primary among active candidates, resolving exact ties deterministically."""
    eligible = [p for p in predictions if p.kind == "horizon_risk" and p.status == "active"]
    primary = min(eligible, key=lambda p: (-p.details["priority_score"], -p.probability, p.name), default=None)
    for prediction in predictions:
        if prediction.kind == "horizon_risk":
            prediction.details["is_primary"] = prediction is primary


def _safe_host_name(host: str) -> str:
    """Return a bounded filesystem-safe host component."""
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in host)[:80]


def _model_paths(model_dir: Path, model_name: str, host: str | None = None) -> tuple[Path, Path]:
    safe_host = _safe_host_name(host) if host is not None else None
    if safe_host and model_name.startswith("risk_"):
        name = f"risk_{safe_host}_{model_name.removeprefix('risk_')}"
    else:
        name = f"{model_name}_{safe_host}" if safe_host else model_name
    return model_dir / f"{name}.joblib", model_dir / f"{name}.json"


def _top_features(encoder, anchor: Anchor, model_metadata: dict) -> list[dict]:
    """Rank top three features by importance times absolute deviation from training median."""
    entries = model_metadata.get("explainability", [])
    if not entries:
        return []
    names = list(encoder.get_feature_names_out())
    values = encoder.transform([anchor.inputs]).toarray()[0]
    current = dict(zip(names, values))
    ranked = []
    for entry in entries:
        name = entry["feature"]
        value = float(current.get(name, 0.0))
        median_value = float(entry["training_median"])
        importance = float(entry["importance"])
        contribution = importance * abs(value - median_value)
        ranked.append({
            "feature": name,
            "importance": importance,
            "training_median": median_value,
            "current_value": value,
            "contribution": contribution,
        })
    ranked.sort(key=lambda item: (-item["contribution"], item["feature"]))
    return ranked[:3]


def _explainability_metadata(examples: list[tuple[Anchor, str | int]], anchor: Anchor,
                             encoder, model) -> dict:
    """Compute training medians and impurity importances for future saved-model explanations."""
    import numpy as np

    matrix = encoder.transform([row.inputs for row, _ in examples]).tocsr()
    names = list(encoder.get_feature_names_out())
    importances = getattr(model, "feature_importances_", None)
    if importances is None:
        return {"explainability": []}
    entries = []
    for index, name in enumerate(names):
        median_value = float(np.median(matrix.getcol(index).toarray().ravel()))
        entries.append({
            "feature": name,
            "importance": float(importances[index]),
            "training_median": median_value,
        })
    return {"explainability": entries}


def _distribution(examples: list[tuple[Anchor, str | int]], anchor: Anchor,
                  model_name: str | None = None, model_dir: Path | None = None,
                  labels_sha: str = "none", retrain_minutes: int = 60,
                  host: str | None = None, load_only: bool = False,
                  explanation_out: list | None = None) -> dict:
    """Fit on historical examples and attach top features ranked by importance times deviation from the training median."""
    from sklearn import __version__ as sklearn_version
    positive_examples = sum(label == 1 for _, label in examples)
    if not load_only and (
            len(examples) < MIN_EXAMPLES
            or len({label for _, label in examples}) < 2
            or (model_name is not None and model_name.startswith("risk_brute_force")
                and positive_examples < MIN_EXAMPLES)):
        if model_dir is not None and model_name is not None and host is not None:
            model_dir.mkdir(parents=True, exist_ok=True)
            _, metadata_path = _model_paths(model_dir, model_name, host)
            metadata = {
                "trained_at": time.time_ns() // 1_000_000,
                "untrainable": True,
                "host": host,
                "labels_sha256": labels_sha,
                "sklearn_version": sklearn_version,
                "schema_version": SCHEMA_VERSION,
                "model_version": MODEL_VERSION,
            }
            metadata_path.write_text(json.dumps(metadata, sort_keys=True), encoding="utf-8")
        return {}
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction import DictVectorizer
    if load_only:
        state = _saved_model_state(model_dir, host, model_name, labels_sha, retrain_minutes)
        if state != "valid":
            return {}
        model_path, metadata_path = _model_paths(model_dir, model_name, host)
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        cache_key = f"saved:{host}:{model_name}:{model_path.stat().st_mtime_ns}"
        with _FIT_CACHE_LOCK:
            fitted = _FIT_CACHE.get(cache_key)
            if fitted is not None:
                _FIT_CACHE.move_to_end(cache_key)
        if fitted is None:
            import joblib
            fitted = joblib.load(model_path)
            with _FIT_CACHE_LOCK:
                _FIT_CACHE[cache_key] = fitted
                if len(_FIT_CACHE) > _FIT_CACHE_SIZE:
                    _FIT_CACHE.popitem(last=False)
        encoder, model = fitted
        if explanation_out is not None:
            explanation_out.append(_top_features(encoder, anchor, metadata))
        probabilities = model.predict_proba(encoder.transform([anchor.inputs]))[0]
        return {label.item(): float(value) for label, value in zip(model.classes_, probabilities)}
    digest = hashlib.sha256()
    for row, label in examples:
        encoded = json.dumps((row.inputs, label), sort_keys=True, allow_nan=False,
                             separators=(",", ":")).encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    signature = digest.hexdigest()
    fitted = None
    metadata = None
    needs_fit = True
    if model_dir is not None and model_name is not None:
        model_dir = Path(model_dir)
        model_path, metadata_path = _model_paths(model_dir, model_name, host)
        try:
            if model_path.exists() and metadata_path.exists():
                metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                age_ms = time.time_ns() // 1_000_000 - metadata["trained_at"]
                valid = (
                    (host is None or metadata.get("host") == host)
                    and metadata["labels_sha"] == labels_sha
                    and age_ms <= retrain_minutes * 60_000
                    and metadata["sklearn_version"] == sklearn_version
                    and metadata["schema_version"] == SCHEMA_VERSION
                    and metadata["model_version"] == MODEL_VERSION
                    and isinstance(metadata.get("explainability"), list)
                    and metadata.get("joblib_sha256") == hashlib.sha256(model_path.read_bytes()).hexdigest()
                )
                if valid:
                    with _FIT_CACHE_LOCK:
                        fitted = _FIT_CACHE.get(signature)
                        if fitted is not None:
                            _FIT_CACHE.move_to_end(signature)
                    if fitted is None:
                        import joblib
                        fitted = joblib.load(model_path)
                    needs_fit = False
        except Exception as exc:
            LOG.warning("Could not load saved forecast model %s (%s); retraining",
                        model_name, type(exc).__name__)
            fitted = None
            needs_fit = True
    else:
        with _FIT_CACHE_LOCK:
            fitted = _FIT_CACHE.get(signature)
            if fitted is not None:
                _FIT_CACHE.move_to_end(signature)
                needs_fit = False
    if fitted is None:
        encoder = DictVectorizer()
        inputs = encoder.fit_transform([row.inputs for row, _ in examples])
        model = RandomForestClassifier(n_estimators=96, min_samples_leaf=2, random_state=42, n_jobs=1)
        model.fit(inputs, [label for _, label in examples])
        fitted = (encoder, model)
        explainability = _explainability_metadata(examples, anchor, encoder, model)
        if model_dir is not None and model_name is not None:
            import joblib
            model_dir.mkdir(parents=True, exist_ok=True)
            model_path, metadata_path = _model_paths(model_dir, model_name, host)
            joblib.dump(fitted, model_path)
            joblib_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
            class_counts = {}
            for _, label in examples:
                name = str(label)
                class_counts[name] = class_counts.get(name, 0) + 1
            metadata = {
                "trained_at": time.time_ns() // 1_000_000,
                "number_of_examples": len(examples),
                "class_counts": class_counts,
                "host": host,
                "labels_sha256": labels_sha,
                "labels_sha": labels_sha,
                "joblib_sha256": joblib_sha,
                "sklearn_version": sklearn_version,
                "schema_version": SCHEMA_VERSION,
                "model_version": MODEL_VERSION,
                **explainability,
            }
            metadata_path.write_text(json.dumps(metadata, sort_keys=True), encoding="utf-8")
            with _FIT_CACHE_LOCK:
                _FIT_CACHE[signature] = fitted
                _FIT_CACHE.move_to_end(signature)
                if len(_FIT_CACHE) > _FIT_CACHE_SIZE:
                    _FIT_CACHE.popitem(last=False)
        else:
            with _FIT_CACHE_LOCK:
                existing = _FIT_CACHE.get(signature)
                if existing is not None:
                    fitted = existing
                    _FIT_CACHE.move_to_end(signature)
                else:
                    _FIT_CACHE[signature] = fitted
                    if len(_FIT_CACHE) > _FIT_CACHE_SIZE:
                        _FIT_CACHE.popitem(last=False)
    encoder, model = fitted
    if metadata is None or not isinstance(metadata.get("explainability"), list):
        explainability = _explainability_metadata(examples, anchor, encoder, model)
        metadata = explainability
        if model_dir is not None and model_name is not None:
            _, metadata_path = _model_paths(Path(model_dir), model_name, host)
            if metadata_path.exists():
                saved_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                saved_metadata.update(explainability)
                metadata_path.write_text(json.dumps(saved_metadata, sort_keys=True), encoding="utf-8")
                metadata = saved_metadata
    if explanation_out is not None:
        explanation_out.append(_top_features(encoder, anchor, metadata))
    probabilities = model.predict_proba(encoder.transform([anchor.inputs]))[0]
    return {label.item(): float(value) for label, value in zip(model.classes_, probabilities)}


def _predict(rows: list[Anchor], recordings: list[Recording], sensitivity: dict[str, int],
             model_dir: Path | None = None, labels_sha: str = "none",
             retrain_minutes: int = 60, host: str | None = None) -> list[Prediction]:
    """Train on resolved older outcomes, with a temporal gap before the inference window."""
    current = rows[-1]
    cutoff = min(current.start, current.first)
    # A target cannot cross a known recording boundary, even across a short recording pause.
    boundaries = sorted({time for rec in recordings for time in (rec.start, rec.end + 1)})
    next_examples = [(a, b.kind) for a, b in zip(rows, rows[1:])
                     if b.at < cutoff and b.at - a.at <= HORIZON_MS
                     and bisect_right(boundaries, a.first) == bisect_right(boundaries, b.at)]
    predictions = []
    next_explanation = []
    dist = _distribution(next_examples, current, "next_event", model_dir,
                         labels_sha, retrain_minutes, host,
                         explanation_out=next_explanation)
    if dist:
        best = min(dist, key=lambda name: (-dist[name], name))
        predictions.append(Prediction("next_event", best, dist[best], "predicted",
                                      {"probabilities": dist, "training_examples": len(next_examples),
                                       "top_features": next_explanation[0] if next_explanation else []}))
    completed = [rec for rec in recordings if rec.end < cutoff]
    examples: dict[str, list] = {risk: [] for risk in POLICIES}
    index = 0
    for row in rows:
        while index < len(completed) and completed[index].end < row.at:
            index += 1
        if index == len(completed):
            break
        record = completed[index]
        if min(row.first, row.start) < record.start:
            continue
        for risk in record.times:
            label = record.target(risk, row.at)
            if label is not None:
                examples[risk].append((row, label))
    for risk, training in examples.items():
        risk_explanation = []
        dist = _distribution(training, current, f"risk_{risk}", model_dir,
                             labels_sha, retrain_minutes, host,
                             explanation_out=risk_explanation)
        if not dist:
            continue
        signals = current.signals.get(risk, [])
        asset = sensitivity.get(risk, sensitivity.get("*", 40))
        status, score = classify(risk, dist[1], signals, asset)
        policy = POLICIES[risk]
        predictions.append(Prediction("horizon_risk", risk, dist[1], status, {
            "signals": signals, "minimum_evidence": policy.minimum, "minimum_probability": policy.probability,
            "evidence_strength": min(100, 100 * len(set(signals)) / policy.families),
            "base_priority": policy.impact, "asset_sensitivity": asset, "priority_score": score,
            "training_examples": len(training), "positive_examples": sum(label for _, label in training),
            "horizon_end_ms": current.at + HORIZON_MS,
            "top_features": risk_explanation[0] if risk_explanation else [],
        }))
    rank_primary(predictions)
    for prediction in predictions:
        prediction.details.update(as_of_ms=current.at, training_cutoff_exclusive_ms=cutoff)
    return predictions


def _saved_model_state(model_dir: Path, host: str, model_name: str,
                       labels_sha: str, retrain_minutes: int) -> str:
    model_path, metadata_path = _model_paths(model_dir, model_name, host)
    if not metadata_path.exists():
        return "missing"
    try:
        from sklearn import __version__ as sklearn_version
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata.get("host") != host:
            return "missing"
        age_ms = time.time_ns() // 1_000_000 - metadata["trained_at"]
        valid = (
            metadata.get("labels_sha256", metadata.get("labels_sha")) == labels_sha
            and age_ms <= retrain_minutes * 60_000
            and metadata["sklearn_version"] == sklearn_version
            and metadata["schema_version"] == SCHEMA_VERSION
            and metadata["model_version"] == MODEL_VERSION
        )
        if not valid:
            return "missing"
        if metadata.get("untrainable"):
            return "untrainable"
        if not isinstance(metadata.get("explainability"), list):
            return "missing"
        if not model_path.exists():
            return "missing"
        if metadata.get("joblib_sha256") != hashlib.sha256(model_path.read_bytes()).hexdigest():
            return "missing"
        return "valid"
    except (OSError, KeyError, TypeError, ValueError, EOFError):
        return "missing"


def _saved_model_valid(model_dir: Path, host: str, model_name: str,
                       labels_sha: str, retrain_minutes: int) -> bool:
    return _saved_model_state(model_dir, host, model_name,
                              labels_sha, retrain_minutes) in ("valid", "untrainable")


def _predict_saved(host: str, rows: list[Anchor], recordings: list[Recording],
                   sensitivity: dict[str, int], model_dir: Path,
                   labels_sha: str, retrain_minutes: int) -> list[Prediction]:
    """Load and predict from valid host models without rebuilding training history."""
    if not rows:
        return []
    current = rows[-1]
    cutoff = min(current.start, current.first)
    predictions = []
    next_explanation = []
    dist = _distribution([], current, "next_event", model_dir, labels_sha,
                         retrain_minutes, host, load_only=True,
                         explanation_out=next_explanation)
    if dist:
        best = min(dist, key=lambda name: (-dist[name], name))
        predictions.append(Prediction("next_event", best, dist[best], "predicted",
                                      {"probabilities": dist, "training_examples": 0,
                                       "top_features": next_explanation[0] if next_explanation else []}))
    host_recordings = [rec for rec in recordings if rec.host == host]
    risks = sorted({risk for rec in host_recordings for risk in rec.times})
    for risk in risks:
        model_name = f"risk_{risk}"
        risk_explanation = []
        dist = _distribution([], current, model_name, model_dir, labels_sha,
                             retrain_minutes, host, load_only=True,
                             explanation_out=risk_explanation)
        if not dist:
            continue
        signals = current.signals.get(risk, [])
        asset = sensitivity.get(risk, sensitivity.get("*", 40))
        status, score = classify(risk, dist[1], signals, asset)
        policy = POLICIES[risk]
        predictions.append(Prediction("horizon_risk", risk, dist[1], status, {
            "signals": signals, "minimum_evidence": policy.minimum,
            "minimum_probability": policy.probability,
            "evidence_strength": min(100, 100 * len(set(signals)) / policy.families),
            "base_priority": policy.impact, "asset_sensitivity": asset,
            "priority_score": score, "training_examples": 0,
            "positive_examples": 0, "horizon_end_ms": current.at + HORIZON_MS,
            "top_features": risk_explanation[0] if risk_explanation else [],
        }))
    rank_primary(predictions)
    for prediction in predictions:
        prediction.details.update(as_of_ms=current.at, training_cutoff_exclusive_ms=cutoff)
    return predictions


@dataclass
class ForecastStats:
    """Counts of modeled heads and forecast rows written by this invocation."""

    hosts: int = 0
    next_events: int = 0
    horizon_risks: int = 0
    active: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    withdrawn: int = 0


def _persist(db: sqlite3.Connection, anchor: Anchor, predictions: list[Prediction],
             refresh_risks: bool, stats: ForecastStats) -> None:
    """Reconcile this model's slots atomically, preserving IDs referenced by alerts."""
    existing = {}
    for row in db.execute("SELECT * FROM forecasts WHERE feature_vector_id=? AND model_version=?",
                          (anchor.fid, MODEL_VERSION)):
        key = (row["kind"], row["class_name"] if row["kind"] == "horizon_risk" else "")
        existing[key] = row
    for pred in predictions:
        details = json.dumps(pred.details, sort_keys=True, allow_nan=False, separators=(",", ":"))
        values = (anchor.at, pred.name, pred.probability, pred.status, details)
        risk = pred.kind == "horizon_risk"
        old = existing.pop((pred.kind, pred.name if risk else ""), None)
        if old is None:
            db.execute("""INSERT INTO forecasts(feature_vector_id,model_version,kind,horizon_seconds,
                       issued_at_ms,class_name,probability,status,details_json) VALUES(?,?,?,?,?,?,?,?,?)""",
                       (anchor.fid, MODEL_VERSION, pred.kind, 600 if risk else None, *values))
            stats.inserted += 1
        elif tuple(old[k] for k in ("issued_at_ms", "class_name", "probability", "status", "details_json")) != values:
            db.execute("UPDATE forecasts SET issued_at_ms=?,class_name=?,probability=?,status=?,details_json=? WHERE id=?",
                       (*values, old["id"]))
            stats.updated += 1
        else:
            stats.unchanged += 1
        stats.next_events += int(not risk)
        stats.horizon_risks += int(risk)
        stats.active += int(pred.status == "active")
    for (kind, _), old in existing.items():
        if (kind == "next_event" or refresh_risks) and old["status"] != "withdrawn":
            db.execute("""UPDATE forecasts SET status='withdrawn',
                       details_json=json_set(details_json,'$.is_primary',json('false')) WHERE id=?""", (old["id"],))
            stats.withdrawn += 1


def run_forecasting(database_path: Path | str, *, sequence_length: int = 20, horizon_seconds: int = 600,
                    labels: Path | None = None, asset_sensitivity: dict[str, dict[str, int]] | None = None,
                    live: bool = False, model_dir: Path | str | None = None,
                    retrain_minutes: int | None = None) -> ForecastStats:
    """Forecast once per latest complete host sequence. Unlabeled risks abstain.

    A live run happens while collectors keep writing, so it does not require a stable snapshot.
    Each forecast is tied to its own feature vector, and the next run refreshes it.
    """
    if type(sequence_length) is not int or sequence_length < 1 or horizon_seconds != 600:
        raise ForecastError("Forecasting requires a positive sequence length and a 600-second horizon.")
    recordings = load_recordings(labels) if labels is not None else []
    assets = asset_sensitivity or {}
    if model_dir is None or retrain_minutes is None:
        from .settings import load_settings
        forecast_settings = load_settings().forecasting
        model_dir = forecast_settings.model_dir if model_dir is None else model_dir
        retrain_minutes = forecast_settings.retrain_minutes if retrain_minutes is None else retrain_minutes
    model_dir = Path(model_dir)
    if not model_dir.is_absolute():
        model_dir = model_dir.resolve()
    labels_sha = "none"
    if labels is not None:
        labels_sha = hashlib.sha256(labels.read_bytes()).hexdigest()
    try:
        with connect(database_path) as db:
            with db:
                db.execute("BEGIN")
                revision = db.execute("PRAGMA data_version").fetchone()[0]
                hosts = _anchors(db, sequence_length, live=live, latest_only=live)
            results = []
            for host, rows in hosts.items():
                if rows:
                    history = [rec for rec in recordings if rec.host == host]
                    if live:
                        needed = ["next_event"] + [
                            f"risk_{risk}" for rec in history for risk in rec.times
                        ]
                        needed = list(dict.fromkeys(needed))
                        all_valid = all(
                            _saved_model_valid(model_dir, host, name, labels_sha, retrain_minutes)
                            for name in needed
                        )
                        if all_valid:
                            predictions = _predict_saved(host, rows, history,
                                                         assets.get(host, {}),
                                                         model_dir, labels_sha,
                                                         retrain_minutes)
                        else:
                            full_hosts = _anchors(db, sequence_length, live=True, host_filter=host)
                            rows = full_hosts.get(host, [])
                            if not rows:
                                # The latest anchor may have changed since the first read.
                                continue
                            predictions = _predict(rows, history, assets.get(host, {}),
                                                   model_dir, labels_sha, retrain_minutes, host)
                    else:
                        predictions = _predict(rows, history, assets.get(host, {}),
                                               model_dir, labels_sha, retrain_minutes, host)
                    results.append((rows[-1], predictions, bool(history)))
            stats = ForecastStats(hosts=len(hosts))
            with write_transaction(db):
                db.execute("BEGIN IMMEDIATE")
                if not live and revision != db.execute("PRAGMA data_version").fetchone()[0]:
                    raise ForecastError("Telemetry changed during forecasting. Run again on a stable snapshot.")
                for anchor, predictions, refresh_risks in results:
                    _persist(db, anchor, predictions, refresh_risks, stats)
            return stats
    except ForecastError:
        LOG.error("Forecast could not be committed")
        raise
    except (ImportError, sqlite3.Error, TypeError, ValueError, KeyError, IndexError, OverflowError) as exc:
        LOG.error("Forecast failed (%s)", type(exc).__name__)
        raise ForecastError("Forecast failed. Check scikit-learn, feature vectors and database setup.") from None
