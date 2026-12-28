"""Exact local Shapley contributions for the reviewed network Isolation Forest."""

from math import comb, expm1, fsum, isclose
from pathlib import Path

from . import activity, anomaly, learning
from .database import connect


def contributions(member: dict, counts: tuple) -> dict:
    """Explain the score against the model's fixed training median, including interactions."""
    values = anomaly._values(counts)
    center = member["center"]
    width = len(anomaly.FEATURES)
    if len(center) != width or len(values) != width:
        raise ValueError("Feature width mismatch")
    scores = [anomaly._score(member, [v if mask & (1 << i) else center[i] for i, v in enumerate(values)])
              for mask in range(1 << width)]
    features = []
    for i, name in enumerate(anomaly.FEATURES):
        bit = 1 << i
        effect = fsum((scores[mask | bit]-scores[mask])/(width*comb(width-1, mask.bit_count()))
                      for mask in range(1 << width) if not mask & bit)
        features.append(dict(metric=name, value=counts[i], reference=round(expm1(center[i]), 2),
                             contribution=effect, score_without=scores[-1-bit]))
    if not isclose(scores[0]+fsum(f["contribution"] for f in features), scores[-1], abs_tol=1e-12):
        raise ValueError("Explanation does not reconcile with the score")
    return dict(baseline=scores[0], score=scores[-1], threshold=member["threshold"],
                features=sorted(features, key=lambda item: -abs(item["contribution"])))


def network(path: Path, minute: int | None = None) -> dict:
    """Recheck the model, cutoff and quality in one snapshot. Never turn a score into a label."""
    if minute is not None and (type(minute) is not int or minute < 0 or minute % learning.MINUTE):
        raise ValueError("Select an exact UTC minute")
    if not path.is_file():
        return dict(status="not_started")
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        version = anomaly._active(db)
        if not version:
            return dict(status="inactive")
        model = anomaly._load(db, version)
        member = model["models"]["network"]["all"]
        row = db.execute(f"""SELECT a.minute,a.flows,a.packets,a.upload,a.download,a.connections
            FROM memory_activity a JOIN memory_minutes m USING(minute)
            JOIN (SELECT minute FROM learning_minutes WHERE {learning.GOOD}
                  AND review IN ('normal','pending')) l USING(minute)
            WHERE a.kind='network' AND a.subject='all' AND m.status='ok' AND a.minute>?
            AND (? IS NULL OR a.minute=?) ORDER BY a.minute DESC LIMIT 1""",
                         (model["minutes"][-1], minute, minute)).fetchone()
        if not row:
            return dict(status="no_eligible_minute")
        contacts = None
        if "contacts" in member:
            group = activity.collect(db, row[0], row[1])
            if group is not None:
                contacts = group.features(include_services=True)
        counts = tuple(row[1:])
        decision = anomaly._evidence(member, counts, contacts)
        detail = contributions(member, counts)
        return dict(status="ok", version=version, minute_ms=row[0], **detail,
                    result=decision["status"], basis=decision["basis"], diagnostic=decision["diagnostic"],
                    contact_coverage=contacts is not None, contact_evidence=(
                        decision["context"][0] if decision["basis"] == "contact_pattern" else None))
