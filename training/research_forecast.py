"""Reproduce the historical port-scan candidate without changing deployed models."""

import json
from pathlib import Path

from netsentry import dataset_sources, forecast, learning, truth
from netsentry.database import connect
from netsentry.settings import Settings

from .center import _dataset
from .research_metrics import binary, ratio

TARGET = "port_scan"
MINUTE = learning.MINUTE


def normal_rows(db) -> list:
    """Use only reviewed, continuous windows with a full future horizon in one session."""
    groups = []
    for row in db.execute(f"""SELECT minute,session,flows,packets,bytes FROM learning_minutes
                              WHERE {learning.TRUSTED} ORDER BY minute"""):
        if not groups or groups[-1][-1][0]+MINUTE != row[0] or groups[-1][-1][1] != row[1]:
            groups.append([])
        groups[-1].append(tuple(row))
    return [(at, group[0][0], "validation", f, p, b, json.dumps({TARGET: 0}))
            for group in groups for at, _, f, p, b in group[:-forecast.HORIZON_MS//MINUTE]]


def fit_forest(train: list, cols: slice = slice(None), trees: int = 128, leaf: int = 4):
    """Fit the research recipe on caller-supplied windows, without registry access."""
    from sklearn.ensemble import RandomForestClassifier

    y = [row[2] for row in train]
    if set(y) != {0, 1}:
        raise ValueError("Both training classes required")
    forest = RandomForestClassifier(n_estimators=trees, min_samples_leaf=leaf,
                                    random_state=42, n_jobs=1, class_weight="balanced")
    return forest.fit([row[1][cols] for row in train], y)


def score_forest(forest, vectors: list) -> list:
    """Return positive-class votes for features only."""
    return forest.predict_proba(vectors)[:, 1].tolist() if vectors else []


def calls(anchors: list, vectors: list, probabilities: list) -> tuple[list, list]:
    """Apply the same causal notification policy without access to outcomes."""
    votes = [p >= .75 for p in probabilities]
    ready, active, issued = truth._persistent_votes(
        anchors, votes, [x[-1] for x in vectors], adaptive=True, delivery_votes=3)
    return [d if ok else None for d, ok in zip(active, ready, strict=True)], issued


def _calls(anchors: list, valid: list, probabilities: list, events: dict | None) -> dict:
    """Score the deployed-style confirmation rule separately from uncalibrated RF scores."""
    actual = [row[2] for row in valid]
    decisions, issued = calls(anchors, [r[1] for r in valid], probabilities)
    false = sum(fire and not y for fire, y in zip(issued, actual, strict=True))
    result = dict(confirmed=binary(actual, decisions), warnings=sum(issued), false_warnings=false,
                  false_per_hour=ratio(60*false, len(actual)),
                  false_per_negative_hour=ratio(60*false, actual.count(0)))
    if events is not None:
        if len(set(actual)) != 2:
            raise ValueError("Both classes required for the historical timing comparison")
        timing = truth._warnings(anchors, [p >= .75 for p in probabilities], actual, events,
                                 bursts=[r[1][-1] for r in valid], adaptive=True, delivery_votes=3)
        timing.pop("windows")
        result["timing"] = timing
    return result


def evaluate(cfg: Settings, version: str, labels: Path) -> dict:
    """Evaluate the fixed Part 20 recipe and controls on identical validation anchors."""
    info, rows = _dataset(cfg, version)
    if (info["source"] != "lab" or info["task"] != "forecast" or
            dataset_sources.digest(labels) != info["labels_sha256"]):
        raise ValueError("Expected matching historical forecast annotations")
    rows = [r for r in rows if r[2] in ("train", "validation")]
    train, valid = truth._windows(rows, TARGET)
    anchors = [(g, t+MINUTE) for t, g, part, *rest in rows
               if part == "validation" and TARGET in json.loads(rest[-1])]
    if (not train or not valid or max(r[0] for r in train) >= min(r[0] for r in valid) or
            max(r[0] for r in rows if r[2] == "train")+MINUTE+forecast.HORIZON_MS >= anchors[0][1]):
        raise ValueError("Missing or overlapping forecast groups")
    groups = {g for g, _ in anchors}
    records = {r.start: r for r in forecast.load_recordings(labels)
               if r.start in groups and TARGET in r.times}
    actual = [r[2] for r in valid]
    if (records.keys() != groups or dataset_sources.digest(labels) != info["labels_sha256"] or
            [records[g].target(TARGET, at) for g, at in anchors] != actual):
        raise ValueError("Annotation coverage disagrees with registry")
    y = [row[2] for row in train]
    if len(set(y)) != 2:
        raise ValueError("Single-class training set")
    models = {"No forecast": binary(actual, [0]*len(valid), [0.0]*len(valid)),
              "Training prevalence": binary(actual, [int(sum(y)*2 >= len(y))]*len(valid),
                                            [sum(y)/len(y)]*len(valid))}
    for name, cols, trees, leaf in (("Three counts", slice(3), 64, 1),
                                     ("Burst age", slice(3, 4), 128, 4),
                                     ("Raw forest", slice(None), 128, 4)):
        forest = fit_forest(train, cols, trees, leaf)
        x = [r[1][cols] for r in valid]
        probabilities = score_forest(forest, x)
        predictions = (forest.predict(x).tolist() if trees == 64 else
                       [p >= (.75 if name == "Raw forest" else .5) for p in probabilities])
        models[name] = binary(actual, predictions, probabilities)
    calls = _calls(anchors, valid, probabilities, {g: r.times[TARGET] for g, r in records.items()})
    models["Confirmed"] = calls.pop("confirmed")
    with connect(learning.location(cfg), read_only=True) as db:
        reviewed = normal_rows(db)
    _, normal = truth._windows(reviewed, TARGET)
    scores = score_forest(forest, [r[1] for r in normal])
    negative = _calls([(g, t+MINUTE) for t, g, *_ in reviewed], normal, scores, None)
    return dict(version=version, annotations=info["labels_sha256"], split="validation",
                target=TARGET, horizon_seconds=forecast.HORIZON_MS//1000, holdout_scored=False,
                training=len(train), groups=len(groups), models=models, **calls, reviewed_normal=negative)
