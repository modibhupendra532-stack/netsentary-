"""Causal session features and review-only inference on observed security events."""

import logging
import json
import math
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from . import model_registry as registry
from .database import connect, write_transaction

LOG = logging.getLogger(__name__)
HORIZON = 600_000
CONTEXT = 3*HORIZON
STAGES = ("discovery","access","process","privilege","resource","movement",
          "communication","transfer","protection")
FIELDS = ("previous_gap","span","events","distinct_stages","peak_weight","last_weight",
          "transitions",*STAGES,*(f"last_{s}" for s in STAGES))


@dataclass(frozen=True)
class ForecastV2Result:
    """Session escalation and next-stage forecast output."""

    status: Literal["not_trained", "abstain", "ok"]
    escalation_probability: float | None
    next_steps: list[tuple[str, float]]
    confidence: float
    model_version: str
    reasons: tuple[str,...] = ()


def vector(session: list[dict], at: int) -> tuple[list[int], int]:
    """Use one ordered incident prefix. Future events and old observations are invisible."""
    from .incidents import STAGE
    rows = []
    for item in session:
        t = item["ts"]
        if not at-CONTEXT <= t <= at:
            continue
        stage = STAGE.get(item["event_type"])
        if stage is None:
            continue
        risk = item["risk"]
        if type(t) is not int or type(risk) not in (int,float) or not 0<=risk<=100:
            raise ValueError("Invalid event")
        rows.append((t,stage,round(risk)))
    rows.sort(key=lambda r:r[0])
    rows = rows[-64:]
    if not rows:
        return [],at
    stages = [r[1] for r in rows]
    gap = rows[-1][0]-rows[-2][0] if len(rows)>1 else CONTEXT+1000
    return [gap//1000,(rows[-1][0]-rows[0][0])//1000,len(rows),len(set(stages)),
            max(r[2] for r in rows),rows[-1][2],sum(a!=b for a,b in zip(stages,stages[1:])),
            *(stages.count(s) for s in STAGES),*(int(s==stages[-1]) for s in STAGES)],rows[0][0]


def score(head: dict, x: list[int]) -> float:
    """Evaluate bounded JSON trees and a separately fitted sigmoid calibrator."""
    trees = head["trees"]
    if not 1<=len(trees)<=128 or len(x)!=head["width"]:
        raise ValueError("Invalid session feature schema")
    total = 0.0
    for tree in trees:
        i = 0
        for _ in range(8):
            feature,value,left,right = tree[i]
            if not math.isfinite(value):
                raise ValueError("Non-finite tree value")
            if feature==-1 and 0<=value<=1:
                total+=value
                break
            if not 0<=feature<len(x):
                raise ValueError("Invalid session feature")
            i = left if x[feature]<=value else right
        else:
            raise ValueError("Invalid tree depth")
    z = head["slope"]*(total/len(trees))+head["intercept"]
    if not math.isfinite(z):
        raise ValueError("Invalid calibration")
    return 1/(1+math.exp(-max(-40,min(40,z))))


def infer(x: list[int], model_dir: Path | str | None = None) -> ForecastV2Result:
    """Rank only supported next events. Scores for different heads need not sum to one."""
    selected = registry.active_session(model_dir)
    if not selected:
        if registry.list_versions(model_dir):
            return ForecastV2Result("abstain",None,[],0.0,"legacy",("Incompatible model",))
        return ForecastV2Result("not_trained",None,[],0.0,"none",("No qualified session model",))
    version,model = selected
    if not x or model["fields"]!=list(FIELDS) or model["horizon_ms"]!=HORIZON:
        return ForecastV2Result("abstain",None,[],0.0,version,("Missing or incompatible evidence",))
    scores = {k:score(model["heads"][k],x) for k in model["approved"]}
    escalation = scores.pop("escalation",None)
    steps = sorted(((k,p) for k,p in scores.items() if p>=0.5),key=lambda z:(-z[1],z[0]))[:3]
    if escalation is not None and 0.25<escalation<0.75:
        escalation = None
    if escalation is None and not steps:
        return ForecastV2Result("abstain",None,[],0.0,version,("Insufficient calibrated evidence",))
    key = "escalation" if escalation is not None else steps[0][0]
    certainty = max(escalation,1-escalation) if escalation is not None else steps[0][1]
    quality = model["evaluation"][key]["balanced_accuracy"]
    reasons = (f"{x[2]} observed events across {x[3]} stages",
               f"Latest stage {STAGES[x[-len(STAGES):].index(1)]}",
               "Model context includes "+", ".join(model["heads"][key]["important"]))
    return ForecastV2Result("ok",escalation,steps,round(certainty*quality,4),version,reasons)


def predict(session: list[dict], features: dict,
            model_dir: Path | str | None = None) -> ForecastV2Result:
    """Run a session-only forecast. Aggregate feature vectors cannot substitute for events."""
    try:
        at = features.get("issued_at_ms",max((r["ts"] for r in session),default=0))
        if len({r.get("session_key") for r in session if r["ts"]<=at})>1:
            raise ValueError("Mixed sessions")
        return infer(vector(session,at)[0],model_dir)
    except Exception:
        LOG.exception("Forecast v2 prediction failed; returning an abstention")
        return ForecastV2Result("abstain", None, [], 0.0, "unavailable")


def refresh(path: Path) -> int:
    """Freeze the evidence actually available at issuance. Never generate historical warnings."""
    from .learning import now_ms
    with connect(path) as db:
        with write_transaction(db):
            db.execute("""CREATE TABLE IF NOT EXISTS session_forecasts(
                event INTEGER PRIMARY KEY REFERENCES incident_events(id) ON DELETE CASCADE,
                first_ms INTEGER NOT NULL, issued_ms INTEGER NOT NULL, inputs TEXT NOT NULL, result TEXT NOT NULL)""")
        now = now_ms()
        new = db.execute("""SELECT e.case_id,MAX(e.id) FROM incident_events e
            JOIN incident_cases c ON e.case_id=c.id WHERE c.closed_ms IS NULL AND e.at_ms=c.last_ms
            AND e.at_ms BETWEEN ? AND ? GROUP BY e.case_id
            HAVING MAX(e.id) NOT IN (SELECT event FROM session_forecasts)""",(now-180000,now)).fetchall()
        added = 0
        for case,event in new:
            events = [dict(row) for row in db.execute("""SELECT at_ms ts,kind event_type,weight risk
                FROM incident_events WHERE case_id=? AND at_ms BETWEEN ? AND ? ORDER BY at_ms,id""",
                (case,now-CONTEXT,now))]
            x,first = vector(events,now)
            result = predict(events,{"issued_at_ms":now})
            # No registry I/O or forest traversal while holding the capture writer lock.
            with write_transaction(db):
                added += db.execute("INSERT OR IGNORE INTO session_forecasts VALUES(?,?,?,?,?)",
                    (event,first,now_ms(),json.dumps(x),json.dumps(asdict(result),allow_nan=False))).rowcount
    return added


def report(path: Path, case: int | None = None) -> dict:
    """Return deployment and issuance status, excluding training vectors."""
    from .learning import now_ms
    try:
        active = registry.active_session()
    except (ValueError,OSError,registry.ModelRegistryError):
        return {"status":"invalid_model"}
    result = dict(status="active" if active else "not_trained",version=active[0] if active else None)
    if not path.is_file():
        return result
    with connect(path,read_only=True) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='session_forecasts'").fetchone():
            return result
        result["recorded"] = db.execute("SELECT COUNT(*) FROM session_forecasts").fetchone()[0]
        row = db.execute("""SELECT issued_ms,result FROM session_forecasts f JOIN incident_events e
            ON f.event=e.id WHERE e.case_id=? ORDER BY issued_ms DESC,event DESC LIMIT 1""",(case,)).fetchone()
        if row:
            result.update(issued_ms=row[0],expired=now_ms()>=row[0]+HORIZON,forecast=json.loads(row[1]))
    return result
