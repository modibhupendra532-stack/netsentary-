"""Train, evaluate and explicitly select independent event-triggered session forecasts."""

import argparse
import json
import logging
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from statistics import mean, median

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))

from netsentry import datasets, forecast_v2 as v2, learning, model_registry as registry, truth
from netsentry.database import connect
from netsentry.forecast import POLICIES
from netsentry.settings import load_settings, SettingsError

LOG = logging.getLogger(__name__)
# Network counts cannot distinguish credential reuse or prove a privilege change.
LABELS = ("escalation",*sorted(set(POLICIES)-{"credential_stuffing","privilege_escalation"}))


def _outcomes(doc: dict, at: int, offsets: tuple) -> dict:
    """Pair predictions to the first strictly future event and first confirmed escalation."""
    result = {}
    for key in ("escalation","next"):
        events = [e for e in doc["events"] if key=="next" or e["escalation"]]
        for event in events:
            stamp = event["lab_ms"]
            if stamp-offsets[0]<=at:
                continue
            target = truth._target([stamp],offsets,at)
            if target is None:
                break
            lead = stamp-offsets[1]-at if target else 0
            if key=="escalation":
                result[key] = (target,lead)
            else:
                for risk in doc["observed_risks"]:
                    hit = int(target and event["risk"]==risk)
                    result[risk] = (hit,lead if hit else 0)
            break
        else:
            for risk in (["escalation"] if key=="escalation" else doc["observed_risks"]):
                result[risk] = (0,0)
    return result


def examples(ledger: Path, registry_path: Path, version: str, manifest: Path, outcomes: Path,
             *, test: bool) -> list:
    """Bind pinned approvals to immutable issue-time feature snapshots without retrospective replay."""
    plan = truth._read(manifest)
    with connect(registry_path,read_only=True) as db:
        db.execute("BEGIN")
        info,_ = datasets._read_version(db,version)
    if info["source"]!="sessions" or info["source_sha256"]!=truth._digest(plan) or not info["split_ready"]:
        raise ValueError("A registered, partitioned and matching session manifest is required")
    sessions = info["sessions"]
    truth.recheck(ledger,[s for s in sessions if s["outcome"]!="unknown"])
    rows = []
    with connect(ledger,read_only=True) as db:
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='session_forecasts'").fetchone():
            raise ValueError("No forecasts recorded at observation time")
        for item,s in zip(plan["sessions"],sessions,strict=True):
            if s["outcome"]=="unknown" or (s["split"]=="test")!=test:
                continue
            doc = truth._read(outcomes/(item["id"]+".json"),item["sha256"])
            for at,raw in db.execute("""SELECT issued_ms,inputs FROM session_forecasts
                    WHERE first_ms>=? AND issued_ms>=? AND issued_ms<? ORDER BY issued_ms,event""",
                    (s["start"],s["start"],s["end"]-v2.HORIZON)):
                x = json.loads(raw)
                if len(x)!=len(v2.FIELDS) or any(type(v) is not int or not 0<=v<=2**24 for v in x):
                    raise ValueError("Invalid issue-time session features")
                labels = _outcomes(doc,at,s["offsets"])
                rows.append((s["split"],s["campaign"],at,x,labels))
    return rows


def _select(rows: list, part: str, key: str) -> list:
    return [(x,labels[key][0],campaign,at,labels[key][1]) for split,campaign,at,x,labels in rows
            if split==part and key in labels]


def _enough(rows: list, minimum: int, campaigns: int) -> bool:
    """Avoid treating repeated alerts within a single campaign as independent evidence."""
    return all(sum(r[1]==y for r in rows)>=minimum and len({r[2] for r in rows if r[1]==y})>=campaigns
               for y in (0,1))


def _fit(train: list, validation: list, width: int) -> dict:
    """Train a bounded forest, then fit a monotone sigmoid on later campaigns only."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression

    forest = RandomForestClassifier(n_estimators=64,max_depth=6,min_samples_leaf=3,
                                    random_state=42,class_weight="balanced",n_jobs=1)
    forest.fit([r[0][:width] for r in train],[r[1] for r in train])
    trees = []
    for estimator in forest.estimators_:
        tree = estimator.tree_
        nodes = []
        for i in range(tree.node_count):
            if tree.children_left[i]==-1:
                counts = tree.value[i][0]
                nodes.append([-1,float(counts[1]/sum(counts)),0,0])
            else:
                nodes.append([int(tree.feature[i]),float(tree.threshold[i]),
                              int(tree.children_left[i]),int(tree.children_right[i])])
        trees.append(nodes)
    x = [r[0][:width] for r in validation]
    prob = forest.predict_proba(x)[:,1].reshape(-1,1)
    cal = LogisticRegression(random_state=42).fit(prob,[r[1] for r in validation])
    names = sorted(range(width),key=lambda i:-forest.feature_importances_[i])[:3]
    head = dict(trees=trees,width=width,slope=float(cal.coef_[0,0]),intercept=float(cal.intercept_[0]),
                important=[v2.FIELDS[i] for i in names if forest.feature_importances_[i]>0])
    if any(abs(v2.score(head,vec)-p)>1e-8 for vec,p in zip(x,cal.predict_proba(prob)[:,1])):
        raise ValueError("Portable model parity check failed")
    return head


def train(rows: list, dataset: str, directory: Path | None = None) -> dict:
    """Stage supported heads only. No test rows enter fitting, calibration or development hashes."""
    development = [r for r in rows if r[0] in ("train","validation")]
    heads,timing,missing = {},{},{}
    for key in LABELS:
        fit,cal = (_select(development,p,key) for p in ("train","validation"))
        if not _enough(fit,16,2) or not _enough(cal,8,2):
            missing[key]=dict(training=dict(Counter(r[1] for r in fit)),
                              calibration=dict(Counter(r[1] for r in cal)))
            continue
        heads[key] = _fit(fit,cal,len(v2.FIELDS))
        timing[key] = _fit(fit,cal,2)
    if not heads:
        return dict(status="insufficient_data",missing=missing)
    candidate = dict(schema="session-v1",state="candidate",dataset=dataset,fields=list(v2.FIELDS),
                     horizon_ms=v2.HORIZON,development=registry.session_hash(development),heads=heads,timing=timing)
    return dict(status="staged",version=registry.save_session(candidate,directory),heads=list(heads),missing=missing)


def _evaluate(head: dict, rows: list, cutoff: float) -> dict:
    """Measure event-triggered validation including misses and unique future-event warning times."""
    scores = [v2.score(head,r[0][:head["width"]]) for r in rows]
    labels = [r[1] for r in rows]
    metrics = truth._metrics(labels,[int(p>=cutoff) for p in scores])
    leads,eligible = {},set()
    for (_,y,campaign,at,lead),p in zip(rows,scores):
        if y:
            event = (campaign,at+lead)
            eligible.add(event)
            if p>=cutoff:
                leads[event] = max(lead,leads.get(event,0))
    metrics.update(brier=mean((p-y)**2 for p,y in zip(scores,labels)),
                   events_with_opportunity=len(eligible),warned_events=len(leads),
                   median_lead_seconds=median(leads.values())/1000 if leads else None,
                   confidence_bins=[])
    for low,high in ((0,.25),(.25,.5),(.5,.75),(.75,1.01)):
        pairs = [(p,y) for p,y in zip(scores,labels) if low<=p<high]
        if pairs:
            metrics["confidence_bins"].append(dict(count=len(pairs),mean_score=mean(p for p,_ in pairs),
                                                    observed=mean(y for _,y in pairs)))
    return metrics


def evaluate(version: str, dataset: str, development: list, holdout: list, directory: Path | None = None) -> dict:
    """Evaluate frozen heads against a timing-only forest on disjoint reserved sessions."""
    model = registry.read_session(version,directory)
    if (model.get("state")!="candidate" or model["dataset"]!=dataset or
            model["development"]!=registry.session_hash(development) or
            any(r[0]!="test" for r in holdout) or {r[1] for r in development}&{r[1] for r in holdout} or
            not holdout or not development or max(r[2] for r in development)+v2.HORIZON>=min(r[2] for r in holdout)):
        raise ValueError("Missing, changed or overlapping evaluation evidence")
    registry.reserve_evaluation(dataset,version,directory)
    evaluation,approved = {},[]
    for key,head in model["heads"].items():
        rows = _select(holdout,"test",key)
        if not _enough(rows,16,3):
            evaluation[key] = {"status":"insufficient_data"}
            continue
        cutoff = 0.75 if key=="escalation" else 0.5
        result = _evaluate(head,rows,cutoff)
        baseline = _evaluate(model["timing"][key],rows,cutoff)
        passed = (head["slope"]>0 and result["fpr"]<=0.2 and result["recall"]>=0.5
                  and result["f1"]>baseline["f1"] and result["brier"]<baseline["brier"])
        if passed:
            approved.append(key)
        evaluation[key] = dict(result,timing=baseline,status="qualified" if passed else "reject")
    model.update(state="evaluated",candidate=version,evaluation=evaluation,approved=approved,
                 holdout=registry.session_hash(holdout))
    return dict(status="evaluated",approved=approved,evaluation=evaluation,
                version=registry.save_session(model,directory))


def main(argv: list[str] | None = None) -> int:
    """Run explicitly on the monitored endpoint. Training never switches the live model."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path)
    subs = parser.add_subparsers(dest="command",required=True)
    for name in ("status","disable"):
        subs.add_parser(name)
    subs.add_parser("activate").add_argument("version")
    for name in ("train","evaluate"):
        sub = subs.add_parser(name)
        sub.add_argument("dataset")
        sub.add_argument("manifest",type=Path)
        sub.add_argument("outcomes",type=Path)
        if name=="evaluate":
            sub.add_argument("version")
    args = parser.parse_args(argv)
    try:
        cfg = load_settings(args.config)
        ledger,path = learning.location(cfg),datasets.location(cfg)
        if args.command=="status":
            result = v2.report(ledger)
            result["available"] = [{"version":d["version"],"groups":d["groups"],"split_ready":d["split_ready"]}
                                   for d in datasets.catalog(path) if d["source"]=="sessions"]
        elif args.command in ("activate","disable"):
            if args.command=="activate":
                artifact = registry.read_session(args.version)
                with connect(path,read_only=True) as db:
                    db.execute("BEGIN")
                    manifest,_ = datasets._read_version(db,artifact["dataset"])
                truth.recheck(ledger,[s for s in manifest["sessions"] if s["outcome"]!="unknown"])
            registry.activate_session(args.version if args.command=="activate" else None)
            result = v2.report(ledger)
        else:
            params = (ledger,path,args.dataset,args.manifest,args.outcomes)
            development = examples(*params,test=False)
            result = (train(development,args.dataset) if args.command=="train" else
                      evaluate(args.version,args.dataset,development,examples(*params,test=True)))
        print(json.dumps(result,indent=2))
        return 0
    except (ValueError,KeyError,TypeError,OSError,sqlite3.Error,SettingsError,registry.ModelRegistryError) as exc:
        LOG.error("Session forecast operation failed (%s)",type(exc).__name__)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
