"""Local training runs, evidence checks, release history and operator commands."""

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import anomaly, datasets, forecast_v2, learning, model_registry as registry, truth
from netsentry.database import connect
from netsentry.settings import Settings, load_settings
from training import session_forecast as sessions

LOG = logging.getLogger(__name__)
Progress = Callable[[int, str], None]
FORESTS = ("random_forest", "extra_trees")
LIVE = ("anomaly", "session")
ERRORS = (ValueError, TypeError, KeyError, IndexError, OSError, RuntimeError, sqlite3.Error)
SCHEMA = """
CREATE TABLE IF NOT EXISTS training_runs(
    id INTEGER PRIMARY KEY, at_ms INTEGER NOT NULL, report TEXT NOT NULL, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS model_controls(
    id INTEGER PRIMARY KEY, at_ms INTEGER NOT NULL, family TEXT NOT NULL,
    operation TEXT NOT NULL, version TEXT, previous TEXT);
"""


def _location(cfg: Settings) -> Path:
    """Keep reports separate from monitored telemetry and model artifacts."""
    path = datasets.location(cfg).with_name("training.db")
    if path.is_symlink() or path.resolve() in (cfg.database.path.resolve(),learning.location(cfg).resolve()):
        raise ValueError("Unsafe training store")
    return path


def _initialize(cfg: Settings) -> Path:
    path = _location(cfg)
    path.parent.mkdir(parents=True,exist_ok=True)
    with connect(path) as db:
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if names and not {"training_runs","model_controls"} <= names:
            raise ValueError("Unexpected training database")
        db.executescript(SCHEMA)
    return path


def _save(cfg: Settings, report: dict) -> dict:
    """Persist aggregate results only. No raw examples, subject names or source paths."""
    with connect(_initialize(cfg)) as db:
        at = learning.now_ms()
        key = db.execute("INSERT INTO training_runs(at_ms,report,digest) VALUES(?,?,?)",
                         (at,json.dumps(report,allow_nan=False),registry.session_hash(report))).lastrowid
    return dict(report,run=key,at_ms=at)


def _decode(row: sqlite3.Row) -> dict:
    report = json.loads(row["report"])
    if not isinstance(report,dict) or registry.session_hash(report)!=row["digest"]:
        raise ValueError("Changed training report")
    return dict(report,run=row["id"],at_ms=row["at_ms"])


def history(cfg: Settings, run: int | None = None) -> list[dict]:
    """Verify recent summaries or return one exact historical report."""
    path = _location(cfg)
    if not path.exists():
        return []
    with connect(path,read_only=True) as db:
        rows = (db.execute("SELECT * FROM training_runs WHERE id=?",(run,)) if run is not None
                else db.execute("SELECT * FROM training_runs ORDER BY id DESC LIMIT 100"))
        return [_decode(r) for r in rows]


def readiness(info: dict) -> dict:
    """Only development labels can determine eligibility for training."""
    parts = info["partitions"]
    choices = []
    for key in sorted(info["quality"]["labels"]):
        if all(key in parts.get(p,{}).get("labels",{}) and not parts[p]["labels"][key]["single_class"]
               for p in ("train","validation")):
            choices.append(key)
    source = info["source"]
    if source=="sessions":
        ready = info["split_ready"] and all(len({s["campaign"] for s in info["sessions"]
                    if s["split"]==part and s["outcome"]!="unknown"})>=2 for part in ("train","validation"))
        return dict(ready=ready,targets=[],models=["session"],
                    reason="Verify issue-time examples and per-class support in the local session command"
                    if ready else "Need assigned splits and two development campaigns per training and validation split")
    if source not in ("lab","cicids2017"):
        return dict(ready=False,targets=[],models=[],reason="No supervised labels for these features")
    return dict(ready=bool(choices),targets=choices,models=list(FORESTS),
                reason="Development comparison only" if choices else
                "Need both outcomes for the same target in training and validation")


def catalog(cfg: Settings) -> list[dict]:
    """Return only counts and compatible training options, excluding test outcomes."""
    return [dict(name=d["name"],dataset=d["version"],source=d["source"],task=d["task"],
                 counts={p:d["partitions"].get(p,{}).get("minutes",0) for p in ("train","validation")},
                 **readiness(d)) for d in datasets.catalog(datasets.location(cfg))]


def _dataset(cfg: Settings, version: str) -> tuple[dict,list]:
    with connect(datasets.location(cfg), read_only=True) as db:
        db.execute("BEGIN")
        return datasets._read_version(db,version)


def _experiment(cfg: Settings, dataset: str, target: str, model: str, trees: int,
                leaf: int, progress: Progress) -> dict:
    """Train bounded metadata models on chronological development splits only."""
    from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
    import sklearn

    if trees not in (32,64,128) or leaf not in (2,4,8) or model not in FORESTS:
        raise ValueError("Unsupported training configuration")
    info,rows = _dataset(cfg,dataset)
    if target not in readiness(info)["targets"]:
        raise ValueError("Insufficient development classes or unsupported target")
    progress(15,"Preparing chronological features")
    scan = info["source"]=="lab" and target=="port_scan"
    if scan:
        fit,valid = truth._windows(rows,target)
    else:
        fit,valid = [],[]
        for _,group,part,f,p,b,encoded in rows:
            if part not in ("train","validation"):
                continue
            labels = json.loads(encoded)
            if target in labels:
                (fit if part=="train" else valid).append((group,[f,p,b],labels[target]))
    if max(r[0] for r in fit)>=min(r[0] for r in valid):
        raise ValueError("Overlapping source groups")
    x,y = [r[1] for r in fit],[r[2] for r in fit]
    features,actual = [r[1] for r in valid],[r[2] for r in valid]
    cls = RandomForestClassifier if model=="random_forest" else ExtraTreesClassifier
    forest = cls(n_estimators=trees,min_samples_leaf=leaf,class_weight="balanced",n_jobs=1,random_state=42)
    progress(30,"Training forest")
    forest.fit(x,y)
    progress(65,"Scoring validation minutes")
    scores = forest.predict_proba(features)[:,1].tolist()
    cutoff = .75 if scan else .5
    votes = [p>=cutoff for p in scores]
    raw = truth._metrics(actual,votes)
    progress(80,"Checking baseline and confusion matrix")
    if scan:
        anchors = [(g,t+learning.MINUTE) for t,g,part,*values in rows
                   if part=="validation" and target in json.loads(values[-1])]
        warnings = truth._warnings(anchors,votes,actual,None,bursts=[a[-1] for a in features],
                                   adaptive=True,verify_vote=True)
        measured = warnings["windows"]
        baseline = RandomForestClassifier(n_estimators=128,min_samples_leaf=4,class_weight="balanced",
                                           n_jobs=1,random_state=42)
        baseline.fit([[a[3]] for a in x],y)
        comparison = truth._metrics(actual,baseline.predict_proba([[a[3]] for a in features])[:,1]>=.5)
    else:
        measured,warnings = raw,None
        comparison = truth._metrics(actual,[int(sum(y)*2>=len(y))]*len(actual))
    recipe = dict(dataset=dataset,model=model,target=target,trees=trees,leaf=leaf,seed=42,
                  cutoff=cutoff,sklearn=sklearn.__version__,task=info["task"],
                  confirmation="adaptive-v2" if scan else None)
    return dict(status="offline",version=registry.session_hash([recipe,x,y,features,scores]),
                recipe=recipe,training=len(y),validation=len(actual),holdout_scored=False,
                metrics=measured,raw=raw,baseline=comparison,notifications=warnings,
                baseline_name="Burst timing" if scan else "Training majority",
                raw_brier=sum((p-label)**2 for p,label in zip(scores,actual))/len(actual))


def run(cfg: Settings, model: str, dataset: str, *, target: str="port_scan", trees: int=128,
        leaf: int=4, manifest: Path | None=None, outcomes: Path | None=None,
        candidate: str | None=None, interval: tuple[int,int] | None=None,
        progress: Progress | None=None) -> dict:
    """Record a completed or failed job. Training and evaluation never activate a model."""
    def update(percent: int, message: str) -> None:
        if progress:
            progress(percent,message)

    update(5,"Checking evidence")
    family = model if model in (*FORESTS,*LIVE) else "unknown"
    try:
        ledger = learning.location(cfg)
        if model in FORESTS:
            result = _experiment(cfg,dataset,target,model,trees,leaf,update)
        elif model=="anomaly":
            if bool(dataset)==(interval is not None):
                raise ValueError("Choose exactly one reference or explicit training interval")
            update(25,"Training on the selected reviewed minutes")
            summary = anomaly.train(ledger,reference=dataset or None,interval=interval)
            update(85,"Checking held-out normal activity")
            network = summary["results"]["network"]
            result = dict(status="candidate" if not network["diagnostic"] else "diagnostic",
                          reference=dataset or None,interval=interval,**summary)
        elif model=="session" and manifest and outcomes:
            args = ledger,datasets.location(cfg),dataset,manifest,outcomes
            update(15,"Checking session snapshots and campaigns")
            development = sessions.examples(*args,test=False)
            if candidate:
                update(50,"Validating frozen candidate on reserved sessions")
                result = sessions.evaluate(candidate,dataset,development,sessions.examples(*args,test=True))
            else:
                update(35,"Training session heads and timing baselines")
                result = sessions.train(development,dataset)
            result.update(dataset=dataset,development_rows=len(development))
        else:
            raise ValueError("Unknown model or missing session evidence")
    except ERRORS as exc:
        LOG.warning("Training job stopped (%s)",type(exc).__name__)
        reason = {"anomaly":"Check the pinned reference or select 80–1440 trusted and varied training minutes.",
                  "session":"Check manifest hashes, review status, campaign splits and the frozen candidate."}
        result = dict(status="failed",error=type(exc).__name__,reason=reason.get(family,
                      "Check dataset integrity, class coverage, target and forest settings."))
    update(95,"Saving local report")
    saved = _save(cfg,dict(result,model=family))
    update(100,saved["status"])
    return saved


def _qualified(cfg: Settings, family: str, version: str) -> None:
    """Resolve immutable artifacts and recheck source eligibility at each operator decision."""
    ledger = learning.location(cfg)
    if family=="anomaly":
        with connect(ledger,read_only=True) as db:
            db.execute("BEGIN")
            model = anomaly._load(db,version)
            if anomaly._shadow(model["models"]["network"]["all"]):
                raise ValueError("Diagnostic network model")
    elif family=="session":
        model = registry.read_session(version)
        if (model.get("schema")!="session-v1" or model.get("state")!="evaluated"
                or not model.get("approved") or model.get("fields")!=list(forecast_v2.FIELDS)
                or model.get("horizon_ms")!=forecast_v2.HORIZON):
            raise ValueError("No qualified evaluation")
        for head in model["approved"]:
            metrics = model["evaluation"][head]
            if (metrics["status"]!="qualified" or head not in model["heads"]
                    or not model["heads"][head]["slope"]>0 or not metrics["fpr"]<=.2
                    or not metrics["recall"]>=.5 or not metrics["f1"]>metrics["timing"]["f1"]
                    or not metrics["brier"]<metrics["timing"]["brier"]):
                raise ValueError("Unsupported session head")
        pin = registry._session_path(model["dataset"],None).with_suffix(".pin")
        if pin.read_text(encoding="ascii")!=model["candidate"]:
            raise ValueError("Evaluation receipt changed")
        info,_ = _dataset(cfg,model["dataset"])
        if info["source"]!="sessions" or not info["split_ready"]:
            raise ValueError("Unsupported release dataset")
        truth.recheck(ledger,[s for s in info["sessions"] if s["outcome"]!="unknown"])
    else:
        raise ValueError("Offline comparisons cannot be deployed")


def _active(cfg: Settings, family: str) -> str | None:
    if family=="anomaly":
        return anomaly.versions(learning.location(cfg))["active"]
    active = registry.active_session()
    return active[0] if active else None


def control(cfg: Settings, family: str, operation: str, version: str | None=None) -> dict:
    """Separate local approval from activation. Refuse rollback across external pointer changes."""
    if family not in LIVE or operation not in ("approve","deploy","rollback"):
        raise ValueError("Unsupported model operation")
    # Serialize operators in the dedicated training DB. anomaly.select takes the shared writer lock.
    with connect(_initialize(cfg)) as db:
        db.execute("BEGIN IMMEDIATE")
        previous = _active(cfg,family)
        if operation=="rollback":
            last = db.execute("""SELECT version,previous FROM model_controls
                WHERE family=? AND operation!='approve' ORDER BY id DESC LIMIT 1""",(family,)).fetchone()
            if version is not None or not last or last[0]!=previous:
                raise ValueError("No matching deployment to undo")
            version = last[1]
        else:
            if not version:
                raise ValueError("Explicit version required")
            if operation=="approve":
                saved = db.execute("""SELECT * FROM training_runs WHERE json_extract(report,'$.version')=?
                    AND json_extract(report,'$.model')=? ORDER BY id DESC LIMIT 1""",(version,family)).fetchone()
                if not saved or _decode(saved)["status"] not in ("candidate","evaluated"):
                    raise ValueError("Review a completed training or evaluation report first")
            elif not db.execute("""SELECT 1 FROM model_controls
                    WHERE family=? AND operation='approve' AND version=?""",(family,version)).fetchone():
                raise ValueError("Operator approval required")
        if version is not None:
            _qualified(cfg,family,version)
        if operation!="approve" and version==previous:
            raise ValueError("Already selected")
        db.execute("INSERT INTO model_controls(at_ms,family,operation,version,previous) VALUES(?,?,?,?,?)",
                   (learning.now_ms(),family,operation,version,previous))
        if operation!="approve":
            if family=="anomaly":
                anomaly.select(learning.location(cfg),"activate" if version else "disable",version)
            else:
                registry.activate_session(version)
    return dict(operation=operation,version=version,previous=previous,active=_active(cfg,family))


def status(cfg: Settings) -> dict:
    """Summarize registry health without exposing raw feature vectors or process identities."""
    ledger = learning.location(cfg)
    controls = []
    path = _location(cfg)
    if path.is_file():
        with connect(path,read_only=True) as db:
            controls = [dict(r) for r in db.execute("SELECT * FROM model_controls ORDER BY id DESC LIMIT 50")]
    try:
        versions = anomaly.versions(ledger)
        current = anomaly.report(ledger)
        worker = current.get("worker_ms")
        health = dict(active=versions["active"],status=current["status"],drift=len(current.get("drift",[])),
                      worker_ms=worker,stale=bool(versions["active"] and
                          (not worker or learning.now_ms()-worker>3*learning.MINUTE)))
        candidates = versions["versions"]
    except ERRORS:
        health,candidates = dict(status="invalid_reference",active=None),[]
    try:
        session = forecast_v2.report(ledger)
        if session.get("version"):
            _qualified(cfg,"session",session["version"])
    except ERRORS:
        session = dict(status="invalid_reference")
    return dict(anomaly=health,anomaly_versions=candidates,session=session,controls=controls)


def main(argv: list[str] | None=None) -> int:
    """Use the local console for pinned files, holdout evaluation and live registry changes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path)
    subs = parser.add_subparsers(dest="command",required=True)
    for command in ("status","datasets","history"):
        subs.add_parser(command)
    subs.add_parser("report").add_argument("run",type=int)
    exp = subs.add_parser("compare")
    exp.add_argument("dataset")
    exp.add_argument("target")
    exp.add_argument("--model",choices=FORESTS,default=FORESTS[0])
    exp.add_argument("--trees",type=int,choices=(32,64,128),default=128)
    exp.add_argument("--leaf",type=int,choices=(2,4,8),default=4)
    subs.add_parser("anomaly").add_argument("reference")
    window = subs.add_parser("anomaly-window")
    window.add_argument("start_ms",type=int)
    window.add_argument("end_ms",type=int)
    for command in ("train-session","evaluate-session"):
        sub = subs.add_parser(command)
        sub.add_argument("dataset")
        sub.add_argument("manifest",type=Path)
        sub.add_argument("outcomes",type=Path)
        if command=="evaluate-session":
            sub.add_argument("candidate")
    for command in ("approve","deploy","rollback"):
        sub = subs.add_parser(command)
        sub.add_argument("family",choices=LIVE)
        if command!="rollback":
            sub.add_argument("version")

    args = parser.parse_args(argv)
    def progress(percent: int, stage: str) -> None:
        print(f"{percent}% {stage}",file=sys.stderr)
    try:
        cfg = load_settings(args.config)
        cmd = args.command
        if cmd=="datasets":
            result = catalog(cfg)
        elif cmd=="status":
            result = status(cfg)
        elif cmd in ("history","report"):
            result = history(cfg,getattr(args,"run",None))
            if cmd=="report":
                if not result:
                    raise ValueError("Missing report")
                result = result[0]
        elif cmd=="compare":
            result = run(cfg,args.model,args.dataset,target=args.target,trees=args.trees,leaf=args.leaf,
                         progress=progress)
        elif cmd=="anomaly":
            result = run(cfg,"anomaly",args.reference,progress=progress)
        elif cmd=="anomaly-window":
            result = run(cfg,"anomaly","",interval=(args.start_ms,args.end_ms),progress=progress)
        elif cmd in ("train-session","evaluate-session"):
            result = run(cfg,"session",args.dataset,manifest=args.manifest,outcomes=args.outcomes,
                         candidate=getattr(args,"candidate",None),progress=progress)
        else:
            result = control(cfg,args.family,cmd,getattr(args,"version",None))
        print(json.dumps(result,indent=2,allow_nan=False))
        return int(isinstance(result,dict) and result.get("status") in ("failed","insufficient_data"))
    except ERRORS as exc:
        LOG.error("Training center could not complete %s (%s)",args.command,type(exc).__name__)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
