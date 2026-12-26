"""Reviewed, versioned Isolation Forests over finalized local activity. Review only."""

import hashlib
import json
import logging
import math
import sqlite3
import struct
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from . import learning, memory
from .database import connect, write_transaction
from .statistical import SCOPES

LOG = logging.getLogger(__name__)
MINUTE = learning.MINUTE
FEATURES = memory.METRICS
TREES = 48
LIMIT = 1440
SCHEMA = """
CREATE TABLE IF NOT EXISTS anomaly_models(
    version TEXT PRIMARY KEY, created_ms INTEGER NOT NULL, document TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS anomaly_changes(
    id INTEGER PRIMARY KEY, changed_ms INTEGER NOT NULL,
    version TEXT REFERENCES anomaly_models(version), operation TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS anomaly_live(
    id INTEGER PRIMARY KEY CHECK(id=1), version TEXT REFERENCES anomaly_models(version),
    minute INTEGER NOT NULL, evaluated_ms INTEGER NOT NULL, document TEXT NOT NULL);
"""


def _encode(value: object) -> str:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _values(counts: tuple, width: int = len(FEATURES)) -> list[float]:
    """Use log counts, rounded to the float32 input seen by sklearn trees."""
    if len(counts) != width or any(type(x) is not int or not 0 <= x < 2**63 for x in counts):
        raise ValueError("Invalid activity counts")
    return [struct.unpack("f", struct.pack("f", math.log1p(x)))[0] for x in counts]


def _path(n: int) -> float:
    """Expected extra path length at a non-singleton isolation tree leaf."""
    if n <= 2:
        return float(n == 2)
    return 2*(math.log(n-1)+0.5772156649015329)-2*(n-1)/n


def _score(model: dict, values: list[float]) -> float:
    """Evaluate plain data trees with bounded traversal. Never unpickle a model."""
    total = 0.0
    for tree in model["trees"]:
        index = 0
        for _ in range(10):
            feature, value, left, right = tree[index]
            if feature == -1:
                total += value
                break
            index = left if values[feature] <= value else right
        else:
            raise ValueError("Invalid tree depth")
    return 2**(-total/model["normalizer"])


def _fit(train: list, calibration: list, test: list, *, width: int = len(FEATURES)) -> dict | None:
    """Fit on reviewed examples, choose a threshold on later data and measure a frozen holdout."""
    if len(train) < 32 or len(calibration) < 16 or len(set(train)) < 8:
        return None
    from sklearn.ensemble import IsolationForest

    x, val, check = ([_values(row, width) for row in part] for part in (train, calibration, test))
    forest = IsolationForest(n_estimators=TREES, max_samples=min(128, len(x)),
                             random_state=19, contamination="auto", n_jobs=1).fit(x)
    trees = []
    for estimator in forest.estimators_:
        tree = estimator.tree_
        depths = tree.compute_node_depths()
        nodes = []
        for i in range(tree.node_count):
            if tree.children_left[i] == -1:
                length = float(depths[i]-1)+_path(int(tree.n_node_samples[i]))
                nodes.append((-1, length, 0, 0))
            else:
                nodes.append((int(tree.feature[i]), float(tree.threshold[i]),
                              int(tree.children_left[i]), int(tree.children_right[i])))
        trees.append(nodes)
    model = dict(trees=trees, normalizer=TREES*_path(forest.max_samples_))
    scores = [_score(model, v) for v in val+check]
    reference = -forest.score_samples(val+check)
    if any(abs(s-r) > 1e-9 for s, r in zip(scores, reference)):
        raise ValueError("Saved tree scores differ from training estimator")
    ordered = sorted(scores[:len(val)])
    threshold = max(0.60, ordered[math.ceil(0.95*len(ordered))-1])
    centers = [median(col) for col in zip(*x)]
    scales = [max(0.2, 1.4826*median(abs(v-center) for v in col))
              for col, center in zip(zip(*x), centers)]
    model.update(center=centers, scale=scales, threshold=threshold,
                 train=len(train), calibration=len(val), test=len(check),
                 calibration_flagged=sum(v > threshold for v in ordered),
                 test_flagged=sum(v > threshold for v in scores[len(val):]))
    return model


def _available(db: sqlite3.Connection) -> bool:
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='anomaly_models'").fetchone())


def _snapshot(db: sqlite3.Connection, minutes: list[int]) -> tuple[str, dict]:
    """Rebuild an exact training snapshot, including the current verdict and quality checks."""
    allowed = set(minutes)
    rows = defaultdict(list)
    digest = hashlib.sha256()
    cursor = db.execute(f"""SELECT a.minute,a.kind,a.subject,a.flows,a.packets,a.upload,a.download,a.connections
        FROM memory_activity a JOIN memory_minutes m USING(minute)
        JOIN (SELECT minute FROM learning_minutes WHERE {learning.TRUSTED}) l USING(minute)
        WHERE m.status='ok' AND a.minute BETWEEN ? AND ? AND a.kind IN (?,?,?)
        ORDER BY a.minute,a.kind,a.subject""", (minutes[0], minutes[-1], *SCOPES))
    for row in cursor:
        if row[0] in allowed:
            digest.update(_encode(tuple(row)).encode())
            rows[row[1], row[2]].append((row[0], tuple(row[3:])))
    if [at for at, _ in rows["network", "all"]] != minutes:
        raise ValueError("Training history expired or review changed")
    return digest.hexdigest(), rows


def _verify(db: sqlite3.Connection, model: dict) -> None:
    """Invalidate a version if a reviewed observation is missing, edited or withdrawn."""
    if (model["schema"] != 1 or tuple(model["features"]) != FEATURES
            or _snapshot(db, model["minutes"])[0] != model["snapshot"]):
        raise ValueError("Model reference changed")


def _shadow(member: dict) -> bool:
    """Keep weak or insufficiently evaluated identities diagnostic only."""
    return member["test"] < 16 or member["test_flagged"]*10 > member["test"]


def _summary(version: str, model: dict) -> dict:
    results = {}
    for scope, members in model["models"].items():
        results[scope] = dict(identities=len(members), diagnostic=sum(map(_shadow, members.values())), **{
            field: sum(m[field] for m in members.values())
            for field in ("train", "calibration", "calibration_flagged", "test", "test_flagged")})
    return dict(version=version, reviewed=len(model["minutes"]), end_ms=model["minutes"][-1]+MINUTE,
                partitions=model["partitions"], results=results)


def train(path: Path) -> dict:
    """Build an inactive candidate outside the writer lock. The operator controls activation."""
    if not path.is_file():
        raise ValueError("Learning has not started")
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        minutes = [r[0] for r in db.execute(f"""SELECT minute FROM learning_minutes
            JOIN memory_minutes USING(minute) WHERE {learning.TRUSTED} AND status='ok'
            ORDER BY minute DESC LIMIT ?""", (LIMIT,))][::-1]
        if len(minutes) < 80:
            raise ValueError("Need at least 80 trusted minutes")
        fingerprint, rows = _snapshot(db, minutes)
    n = len(minutes)
    first, second = n*3//5, n*4//5
    cut, holdout = minutes[first], minutes[second]
    models = {scope: {} for scope in SCOPES}
    for scope in SCOPES:
        # Rank only by training exposure. Neither the held-out values nor the labels choose identities.
        exposure = Counter({name: sum(at < cut for at, _ in history)
                            for (kind, name), history in rows.items() if kind == scope})
        for name, count in exposure.most_common(16):
            if count < 32:
                break
            history = rows[scope, name]
            fit = _fit([v for t, v in history if t < cut], [v for t, v in history if cut <= t < holdout],
                       [v for t, v in history if t >= holdout])
            if fit is not None:
                models[scope][name] = fit
    if "all" not in models["network"]:
        raise ValueError("Insufficient varied network activity")
    model = dict(schema=1, features=FEATURES, snapshot=fingerprint, minutes=minutes,
                 partitions=[first, second-first, n-second], models=models)
    body = _encode(model)
    version = _digest(body)
    with connect(path) as db:
        db.executescript(SCHEMA)
        with write_transaction(db):
            db.execute("BEGIN IMMEDIATE")
            _verify(db, model)
            db.execute("INSERT OR IGNORE INTO anomaly_models VALUES(?,?,?)",
                       (version, learning.now_ms(), body))
    LOG.info("Prepared local anomaly candidate using %d reviewed minutes", n)
    return _summary(version, model)


def _active(db: sqlite3.Connection) -> str | None:
    if not _available(db):
        return None
    row = db.execute("SELECT version FROM anomaly_changes ORDER BY id DESC LIMIT 1").fetchone()
    return row[0] if row else None


def _load(db: sqlite3.Connection, version: str) -> dict:
    row = db.execute("SELECT document FROM anomaly_models WHERE version=?", (version,)).fetchone()
    if not row or _digest(row[0]) != version:
        raise ValueError("Unknown or damaged anomaly model")
    model = json.loads(row[0])
    _verify(db, model)
    return model


def versions(path: Path) -> dict:
    """List immutable local candidates and their reviewed holdout summaries."""
    if not path.is_file():
        return dict(active=None, versions=[])
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if not _available(db):
            return dict(active=None, versions=[])
        items = []
        for version, created, body in db.execute("SELECT * FROM anomaly_models ORDER BY created_ms DESC"):
            if _digest(body) != version:
                items.append(dict(version=version, status="damaged"))
            else:
                items.append(dict(created_ms=created, **_summary(version, json.loads(body))))
        return dict(active=_active(db), versions=items)


def select(path: Path, operation: str, version: str | None = None) -> dict:
    """Atomically promote a verified candidate, restore the previous selection or disable scoring."""
    if not path.is_file() or operation not in ("activate", "rollback", "disable"):
        raise ValueError("Invalid model operation")
    with connect(path) as db, write_transaction(db):
        db.execute("BEGIN IMMEDIATE")
        if not _available(db):
            raise ValueError("No trained models")
        if operation == "rollback":
            previous = db.execute("SELECT version FROM anomaly_changes ORDER BY id DESC LIMIT 1 OFFSET 1").fetchone()
            if not previous:
                raise ValueError("No earlier selection")
            version = previous[0]
        elif operation == "disable":
            version = None
        elif not version:
            raise ValueError("Select a candidate version")
        if version is not None:
            _load(db, version)
        if version != _active(db):
            db.execute("INSERT INTO anomaly_changes(changed_ms,version,operation) VALUES(?,?,?)",
                       (learning.now_ms(), version, operation))
            db.execute("DELETE FROM anomaly_live")
    return dict(active=version)


def _evidence(model: dict, counts: tuple) -> dict:
    """Show deviations from training medians independently of the forest score."""
    values = _values(counts)
    score = _score(model, values)
    distances = [(abs(v-c)/s, k, count, round(math.expm1(c), 1))
                 for k, v, c, s, count in zip(FEATURES, values, model["center"], model["scale"], counts)]
    return dict(score=round(score, 6), threshold=round(model["threshold"], 6), diagnostic=_shadow(model),
                status="flagged" if score > model["threshold"] else "within_threshold",
                context=[dict(metric=k, observed=value, typical=typical)
                         for _, k, value, typical in sorted(distances, reverse=True)[:2]])


def _evaluate(db: sqlite3.Connection, version: str, model: dict, end: int) -> dict:
    """Score a rolling hour after the training cutoff, separating gaps and unseen identities."""
    start = max(end-59*MINUTE, model["minutes"][-1]+MINUTE)
    if start > end:
        return dict(status="waiting_for_new_data", minute=end, version=version)
    rows = db.execute(f"""SELECT a.minute,a.kind,a.subject,a.flows,a.packets,a.upload,a.download,
        a.connections,l.review,l.suspect FROM memory_activity a JOIN memory_minutes m USING(minute)
        JOIN (SELECT minute,review,suspect FROM learning_minutes
              WHERE {learning.GOOD} AND review IN ('normal','pending')) l USING(minute)
        WHERE m.status='ok' AND a.minute BETWEEN ? AND ? AND a.kind IN (?,?,?)
        ORDER BY a.minute,a.kind,a.subject""", (start, end, *SCOPES))
    current, flags, drift = [], [], []
    observed = set()
    history = defaultdict(Counter)
    for row in rows:
        at, scope, subject = row[:3]
        observed.add(at)
        member = model["models"][scope].get(subject)
        identity = dict(scope=scope, subject=subject)
        if member is None:
            if at == end:
                current.append(dict(**identity, status="unknown", score=None, threshold=None, context=[],
                                    diagnostic=None))
            continue
        evidence = _evidence(member, tuple(row[3:8]))
        counts = history[scope, subject]
        counts["scored"] += 1
        hit = evidence["status"] == "flagged"
        counts["flagged"] += hit
        if row[8] == "normal":
            counts["reviewed"] += 1
            counts["false_flags"] += hit
        if hit and not evidence["diagnostic"]:
            flags.append(dict(**identity, minute_ms=at, **evidence))
        if at == end:
            current.append(dict(**identity, **evidence))
    for (scope, subject), count in history.items():
        if count["scored"] >= 20 and count["flagged"]*5 > count["scored"]:
            drift.append(dict(scope=scope, subject=subject, **count))
    evaluated = {scope: sum((c for (kind, _), c in history.items() if kind == scope), Counter())
                 for scope in SCOPES}
    return dict(status="ok" if end in observed else "incomplete", version=version, minute=end,
                covered=len(observed), current=current, drift=drift, evaluation=evaluated, flags=flags,
                quality=_summary(version, model)["results"])


def report(path: Path, *, publish: bool = False) -> dict:
    """Read live evidence or publish a checkpoint from the learning analysis worker."""
    if not path.is_file():
        return {"status": "inactive"}
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        version = _active(db)
        if not version:
            return {"status": "inactive"}
        end = db.execute("SELECT MAX(minute) FROM learning_minutes WHERE analyzed=1").fetchone()[0]
        if end is None:
            return {"status": "waiting"}
        try:
            model = _load(db, version)
        except (ValueError, TypeError, KeyError, IndexError):
            LOG.warning("Anomaly model unavailable or reviewed history changed")
            return {"status": "invalid_reference"}
        result = _evaluate(db, version, model, end)
        last = db.execute("SELECT minute,evaluated_ms FROM anomaly_live WHERE version=?", (version,)).fetchone()
        review = db.execute("SELECT MAX(id) FROM learning_reviews").fetchone()[0]
    if publish:
        now = learning.now_ms()
        with connect(path) as db, write_transaction(db):
            db.execute("BEGIN IMMEDIATE")
            if version != _active(db) or review != db.execute("SELECT MAX(id) FROM learning_reviews").fetchone()[0]:
                return {"status": "selection_changed"}
            db.execute("""INSERT INTO anomaly_live VALUES(1,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET version=excluded.version,minute=excluded.minute,
                    evaluated_ms=excluded.evaluated_ms,document=excluded.document
                WHERE excluded.minute>=anomaly_live.minute""", (version, end, now, _encode(result)))
            last = end, now
    result.update(worker_minute=last[0] if last else None, worker_ms=last[1] if last else None)
    return result
