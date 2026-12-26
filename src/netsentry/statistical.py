"""Read-only statistical monitoring of finalized Part 9 activity, one identity at a time."""

import logging
import math
import sqlite3
from collections import deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from . import learning, memory
from .database import connect

LOG = logging.getLogger(__name__)
SCOPES = ("network", "application", "process")
MINUTE, DAY = learning.MINUTE, memory.DAY
MIN_HISTORY = memory.MIN_HISTORY
FACTORS = (1.0, 1.25, 1.5, 2.0)
WINDOW = 10


@dataclass(frozen=True, slots=True)
class Sample:
    """One observed minute. A reviewed false alarm can be evaluated without being trusted."""

    minute: int
    session: int
    values: tuple[int, ...]
    trusted: bool
    normal: bool


@dataclass(slots=True)
class _Reference:
    """Streaming log-volume moments, with support measured across calendar days."""

    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    days: int = 0
    last_day: int = -1

    def add(self, day: int, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)
        if day != self.last_day:
            self.days += 1
            self.last_day = day


class _Detector:
    """Two-sided shift detector for one metric of a single identity."""

    def __init__(self) -> None:
        self.history = _Reference()
        self.hours = [_Reference() for _ in range(24)]
        self.recent: deque[int] = deque(maxlen=WINDOW)
        self.reset()

    def reset(self) -> None:
        """Break sequential evidence at discontinuities, preserving the trusted reference."""
        self.recent.clear()
        self.ewma = self.up = self.down = 0.0
        self.run = 0

    def train(self, minute: int, value: int) -> None:
        day = minute // DAY
        x = math.log1p(value)
        self.history.add(day, x)
        self.hours[minute // learning.HOUR % 24].add(day, x)

    def observe(self, minute: int, value: int, factor: float) -> dict:
        """Score before training. Single spikes cannot supply a sustained run."""
        self.recent.append(value)
        n = len(self.recent)
        slope = None
        if n >= 3:
            slope = sum((2*i-n+1)*v for i, v in enumerate(self.recent))*6/(n*(n*n-1))
        hour = self.hours[minute // learning.HOUR % 24]
        seasonal = hour.count >= MIN_HISTORY and hour.days >= 2
        ref = hour if seasonal else self.history
        row = dict(value=value, window=n, rolling_mean=round(sum(self.recent)/n, 2),
                   slope=round(slope, 3) if slope is not None else None,
                   reference=ref.count, seasonal=seasonal, change="insufficient_history",
                   expected=None, lower=None, upper=None, z=None, ewma=None,
                   cusum_up=None, cusum_down=None, confidence=None, strength=None)
        if ref.count < MIN_HISTORY:
            return row
        sigma = max(0.20, math.sqrt(ref.m2/(ref.count-1)))
        z = (math.log1p(value)-ref.mean)/sigma
        # Winsorize only the sequential input. A large isolated spike retains its full z.
        residual = max(-3.0, min(3.0, z))
        self.ewma = 0.25*residual + 0.75*self.ewma
        self.up = min(20.0, max(0.0, self.up+residual-0.5))
        self.down = min(20.0, max(0.0, self.down-residual-0.5))
        sign = 1 if z > 0.5 else -1 if z < -0.5 else 0
        self.run = sign + (self.run if self.run*sign > 0 else 0)
        sudden = abs(z)/4
        gradual = 0.0
        if abs(self.run) >= 4:
            cumulative = self.up if sign > 0 else self.down
            gradual = min(cumulative/5, sign*self.ewma/0.8)
        strength = max(sudden, gradual)
        change = "stable"
        confidence = None
        if strength >= factor:
            change = ("sudden" if sudden >= factor else "gradual") + ("_up" if z > 0 else "_down")
            # Evidence tiers, never probabilities or estimates of malicious intent.
            confidence = ("high" if strength >= 1.5*factor and ref.days >= 2 and ref.count >= 120
                          else "moderate" if ref.count >= 60 else "low")
        width = 4*factor*sigma
        row.update(change=change, expected=round(math.expm1(ref.mean), 2),
                   lower=round(max(0.0, math.expm1(ref.mean-width)), 2),
                   upper=round(math.expm1(ref.mean+width), 2), z=round(z, 3),
                   ewma=round(self.ewma, 3), cusum_up=round(self.up, 3),
                   cusum_down=round(self.down, 3), confidence=confidence, strength=strength)
        return row


def replay(samples: Iterable[Sample], metrics: Sequence[str] = memory.METRICS, *,
           factor: float = 1.0, start: int = 0, freeze: bool = False) -> Iterator[tuple[int, dict]]:
    """Replay one chronological history of up to 30 days. Optionally freeze at evaluation start."""
    if factor not in FACTORS or not metrics or len(set(metrics)) != len(metrics):
        raise ValueError("Invalid threshold or metric selection")
    detectors = [_Detector() for _ in metrics]
    previous = None
    first = None
    for item in samples:
        at = item.minute
        if first is None:
            first = at
        if (at < 0 or at % MINUTE or at-first > 30*DAY or (previous and at <= previous.minute)
                or len(item.values) != len(metrics) or any(type(v) is not int or not 0 <= v < 2**63
                                                          for v in item.values)
                or (item.trusted and not item.normal)):
            raise ValueError("Invalid or nonchronological minute series")
        if previous and (at != previous.minute+MINUTE or item.session != previous.session):
            for detector in detectors:
                detector.reset()
        previous = item
        if at >= start:
            yield at, {key: detector.observe(at, value, factor)
                       for key, detector, value in zip(metrics, detectors, item.values)}
        if item.trusted and (at < start or not freeze):
            for detector, value in zip(detectors, item.values):
                detector.train(at, value)


def _history(db: sqlite3.Connection, scope: str, subject: str, end: int) -> Iterator[Sample]:
    """Recheck current quality and reviews in the same snapshot as the activity."""
    rows = db.execute(f"""SELECT a.minute, l.session, a.flows, a.packets, a.upload, a.download,
        a.connections, l.trusted, l.normal FROM memory_activity a
        JOIN memory_minutes m USING(minute)
        JOIN (SELECT minute, session, ({learning.TRUSTED}) AS trusted, ({learning.NORMAL}) AS normal
              FROM learning_minutes WHERE {learning.GOOD} AND review IN ('normal','pending')) l USING(minute)
        WHERE a.kind=? AND a.subject=? AND a.minute BETWEEN ? AND ? AND m.status='ok'
        ORDER BY a.minute""", (scope, subject, end-30*DAY, end))
    for row in rows:
        yield Sample(row[0], row[1], tuple(row[2:7]), bool(row[7]), bool(row[8]))


def _latest(db: sqlite3.Connection) -> int | None:
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_minutes'").fetchone():
        return None
    return db.execute("SELECT MAX(minute) FROM learning_minutes WHERE analyzed=1").fetchone()[0]


def _recent(db: sqlite3.Connection, scope: str, subject: str, end: int, factor: float) -> tuple:
    """Warm sequential state for an extra hour and retain just the displayed hour of flags."""
    latest = {}
    signals = []
    history = _history(db, scope, subject, end)
    for minute, row in replay(history, start=max(0, end-119*MINUTE), factor=factor):
        if minute <= end-learning.HOUR:
            continue
        latest = row
        for key, evidence in row.items():
            if evidence["confidence"]:
                signals.append(dict(minute_ms=minute, metric=key, change=evidence["change"],
                                    confidence=evidence["confidence"], z=evidence["z"]))
    return latest, signals


def scan(path: Path, factor: float = 1.0) -> dict:
    """Check all identities seen in the last hour, including processes that have exited."""
    if factor not in FACTORS:
        raise ValueError("Unknown statistical threshold")
    if not path.is_file():
        return {"status": "waiting"}
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        end = _latest(db)
        if end is None:
            return {"status": "waiting"}
        identities = db.execute("""SELECT DISTINCT kind,subject FROM memory_activity
            WHERE minute>? AND minute<=? AND kind IN (?,?,?) ORDER BY kind,subject""",
            (end-learning.HOUR, end, *SCOPES))
        observed = dict.fromkeys(SCOPES, 0)
        ready = dict.fromkeys(SCOPES, 0)
        signals = []
        for scope, subject in identities:
            latest, flags = _recent(db, scope, subject, end, factor)
            if latest:
                observed[scope] += 1
                ready[scope] += int(latest["flows"]["reference"] >= MIN_HISTORY)
                signals.extend(dict(scope=scope, subject=subject, **flag) for flag in flags)
        covered = db.execute(f"""SELECT COUNT(*) FROM learning_minutes JOIN memory_minutes USING(minute)
            WHERE minute>? AND minute<=? AND {learning.GOOD} AND review IN ('normal','pending')
            AND status='ok'""", (end-learning.HOUR, end)).fetchone()[0]
    return dict(status="ok" if covered == 60 else "partial", minute=end, covered_minutes=covered,
                factor=factor, observed=observed, ready=ready, signals=sorted(signals, key=lambda r: r["minute_ms"]))


def report(path: Path, scope: str = "network", subject: str | None = None, *,
           factor: float = 1.0) -> dict:
    """Summarize an active identity without silently falling back to stale healthy observations."""
    if scope not in SCOPES or factor not in FACTORS:
        raise ValueError("Unknown statistical scope or threshold")
    if not path.is_file():
        return {"status": "waiting"}
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        end = _latest(db)
        if end is None:
            return {"status": "waiting"}
        quality = db.execute(f"""SELECT ({learning.GOOD}) AND review IN ('normal','pending')
            AND status='ok' FROM learning_minutes JOIN memory_minutes USING(minute)
            WHERE minute=?""", (end,)).fetchone()
        if not quality or not quality[0]:
            return dict(status="incomplete", minute=end)
        entities = [r[0] for r in db.execute("""SELECT subject FROM memory_activity
            WHERE minute=? AND kind=? ORDER BY upload+download DESC,subject""", (end, scope))]
        if not entities or (subject is not None and subject not in entities):
            return dict(status="unattributed", minute=end, entities=entities)
        subject = subject if subject is not None else entities[0]
        latest, signals = _recent(db, scope, subject, end, factor)
    return dict(status="ok", minute=end, scope=scope, subject=subject, entities=entities,
                factor=factor, metrics=latest, signals=signals)


def calibrate(samples: Sequence[Sample], metrics: Sequence[str] = memory.METRICS, *,
              boundaries: tuple[int, int] | None = None) -> dict:
    """Choose the lowest factor within one flagged normal minute per hour on validation only."""
    normal = [s for s in samples if s.normal]
    count = len(normal)
    if count < 5*MIN_HISTORY and boundaries is None:
        return dict(status="insufficient_review", normal_minutes=count)
    validation, test = boundaries or (normal[count*3//5].minute, normal[count*4//5].minute)
    train = sum(s.trusted and s.minute < validation for s in normal)
    val = sum(validation <= s.minute < test for s in normal)
    size = sum(s.minute >= test for s in normal)
    summary = dict(normal_minutes=count, train_trusted=train, validation_minutes=val, test_minutes=size)
    if min(train, val, size) < MIN_HISTORY:
        return dict(status="insufficient_review", **summary)

    def strengths(begin: int, end: int | None) -> list[float]:
        # Warm from the same frozen training set. Reset between validation and test.
        selected = (s for s in normal if s.minute < validation or
                    (s.minute >= begin and (end is None or s.minute < end)))
        return [max(m["strength"] for m in row.values())
                for _, row in replay(selected, metrics, start=begin, freeze=True)]

    scores = strengths(validation, test)
    counts = {factor: sum(score >= factor for score in scores) for factor in FACTORS}
    chosen = next((f for f in FACTORS if counts[f]*60 <= val), None)
    summary.update(validation_flagged=counts, factor=chosen)
    if chosen is None:
        return dict(status="target_unmet", **summary)
    flagged = sum(score >= chosen for score in strengths(test, None))
    LOG.info("Evaluated statistical calibration on %d reviewed holdout minutes", size)
    return dict(status="evaluated", test_flagged=flagged,
                test_flagged_per_hour=round(60*flagged/size, 3),
                test_target_met=flagged*60 <= size, **summary)


def calibration_report(path: Path, scope: str = "network", subject: str = "all") -> dict:
    """Evaluate existing human reviews without updating thresholds or the ledger."""
    if scope not in SCOPES:
        raise ValueError("Unknown statistical scope")
    if not path.is_file():
        return {"status": "waiting"}
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        end = _latest(db)
        if end is None:
            return {"status": "waiting"}
        samples = list(_history(db, scope, subject, end))
    return calibrate(samples)
