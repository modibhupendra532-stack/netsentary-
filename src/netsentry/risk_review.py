"""Offline, scan-specific review of the original fusion weights and severity thresholds."""

import json
from collections import defaultdict
from pathlib import Path

from . import dataset_sources, datasets, risk
from .database import connect
from .forecast import load_recordings
from .learning import MINUTE
from .storage import split_risk_evidence

BANDS = (40, 70, 90)


def _evaluate(samples: list, weights: dict) -> dict:
    """Each recorded scan or covered negative minute contributes at most one peak score."""
    pairs = []
    for label, anchors in samples:
        scores = [risk.calculate_risk(*a, weights) for a in anchors]
        pairs.append((label, max((s for s in scores if s is not None), default=0.)))
    bands = {}
    for threshold in BANDS:
        bands[threshold] = dict(tp=sum(y and s>=threshold for y,s in pairs),
                                fn=sum(y and s<threshold for y,s in pairs),
                                fp=sum(not y and s>=threshold for y,s in pairs),
                                tn=sum(not y and s<threshold for y,s in pairs))
    return dict(thresholds=bands, mean_squared_error=(
        sum((y-s/100)**2 for y,s in pairs)/len(pairs) if pairs else None))


def calibrate(train: list, validation: list, weights: dict) -> dict:
    """Fit on training alone. Require multi-source support for both outcomes before comparison."""
    weights = {k:weights.get(k,0.) for k in risk.DEFAULT_WEIGHTS}
    result = dict(weights=weights, decision="insufficient_evidence", holdout_scored=False,
                  training=_evaluate(train,weights), validation=_evaluate(validation,weights))
    counts = {}
    for split, samples in (("train", train), ("validation", validation)):
        counts[split] = {k:sum(any(a[i] is not None for a in anchors) for _,anchors in samples)
                         for i,k in enumerate(("rule","anomaly","forecast"))}
        for label in (0,1):
            counts[split][f"complete_class_{label}"] = sum(
                y==label and any(None not in a for a in anchors) for y,anchors in samples)
    result["support"] = counts
    if any(c[f"complete_class_{y}"] < 10 for c in counts.values() for y in (0,1)):
        return result
    candidates = [weights] + [dict(rule=r,anomaly=a,forecast=100-r-a)
                              for r in range(10,90,10) for a in range(10,100-r,10)]
    best = min(candidates,key=lambda w: _evaluate(train,w)["mean_squared_error"])
    check = _evaluate(validation,best)
    current = result["validation"]
    better = check["mean_squared_error"] < current["mean_squared_error"] and all(
        check["thresholds"][t][k] <= current["thresholds"][t][k]
        for t in BANDS for k in ("fp","fn"))
    result.update(candidate=best,candidate_validation=check,decision="review_only" if better else "retain")
    return result


def review(registry: Path, version: str, database: Path, labels: Path, weights: dict) -> dict:
    """Replay contemporaneous detection evidence on registered lab training and validation only."""
    with connect(registry, read_only=True) as db:
        db.execute("BEGIN")
        info, rows = datasets._read_version(db, version)
    batch = dataset_sources.read("lab",database,labels=labels)
    if info["source"] != "lab" or datasets.prepare(batch)[0]["version"] != version:
        raise ValueError("Historical telemetry or annotations do not match this version")
    records = load_recordings(labels)
    if dataset_sources.digest(labels) != info["labels_sha256"]:
        raise ValueError("Annotations changed")
    splits = {g:s for _,g,s,*_ in rows if s in ("train","validation")}
    if any(g in splits and s=="purged" for _,g,s,*_ in rows):
        raise ValueError("Review requires entire separated recording groups")
    samples = defaultdict(list)
    with connect(database, read_only=True) as db:
        db.execute("BEGIN")
        alerts, _ = risk._risk_inputs(db)
        forecasts = risk._primary_forecasts(db)
        for rec in records:
            if rec.start not in splits or "port_scan" not in rec.times:
                continue
            events = sorted(rec.times["port_scan"])
            if any(b-a<MINUTE for a,b in zip(events,events[1:])):
                raise ValueError("Overlapping scan review intervals")
            positives = {stamp:[] for stamp in events}
            # A negative requires actual flow metadata and no overlap with an event response interval.
            covered = db.execute("""SELECT DISTINCT last_seen_ms/?*? FROM network_events
                WHERE host_id=? AND last_seen_ms>=? AND last_seen_ms<?""",(MINUTE,MINUTE,rec.host,rec.start,rec.end))
            negatives = {t:[] for t, in covered if t>=rec.start and t+MINUTE<=rec.end
                         and not any(t-MINUTE<stamp<t+MINUTE for stamp in events)}
            for fid, group in alerts.items():
                at = group[0]["window_end_ms"]
                if not rec.start<=at<rec.end:
                    continue
                signals = {}
                for row in group:
                    evidence, prior = split_risk_evidence(json.loads(row["evidence_json"]))
                    if evidence[0]["detector"] not in ("port_scan","isolation_forest"):
                        continue
                    raw = prior["detector_input"] if prior else dict(score=row["risk_score"],
                                                                    explanation=row["explanation"])
                    channel, signal = risk._detection_signal(row,evidence,raw)
                    signals[channel] = max(signals.get(channel,0.),signal.value)
                if "rule" not in signals:
                    continue
                forecast = forecasts.get(fid)
                point = (signals["rule"], signals.get("anomaly"),
                         forecast.value if forecast and forecast.name=="port_scan" else None)
                match = next((t for t in events if t<=at<t+MINUTE),None)
                if match is not None:
                    positives[match].append(point)
                elif at//MINUTE*MINUTE in negatives:
                    negatives[at//MINUTE*MINUTE].append(point)
            part = samples[splits[rec.start]]
            part.extend((1,values) for values in positives.values())
            part.extend((0,values) for values in negatives.values())
    if not samples["train"] or not samples["validation"]:
        raise ValueError("Need chronological scan recording groups")
    return dict(scope="historical_scan_detection", **calibrate(samples["train"],samples["validation"],weights))
