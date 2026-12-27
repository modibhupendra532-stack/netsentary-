"""Join independent lab outcomes to complete, time-aligned endpoint observations."""

import hashlib
import json
import logging
import re
import sqlite3
from bisect import bisect_right
from collections import Counter
from pathlib import Path
from statistics import median

from . import learning
from .database import connect
from .dataset_sources import Batch, Sample, MINUTE, _time
from .forecast import HORIZON_MS, POLICIES

LOG = logging.getLogger(__name__)
PARTITIONS = ("train","validation","test")
OUTCOMES = ("normal","suspicious","escalated","unknown")


def _require(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",",":")).encode()).hexdigest()


def _unique(fields: list) -> dict:
    result = dict(fields)
    _require(len(fields) == len(result), "Duplicate session field")
    return result


def _read(path: Path, expected: str | None = None) -> dict:
    """Reject duplicate JSON keys and compare the exact bytes used for the import."""
    _require(path.is_file() and not path.is_symlink(), "Missing or linked session document")
    data = path.read_bytes()
    if expected is not None:
        _require(hashlib.sha256(data).hexdigest() == expected, "Independent outcome digest mismatch")
    value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique)
    _require(isinstance(value,dict), "Expected session object")
    return value


def _shape(item: object, fields: str) -> None:
    _require(isinstance(item,dict) and set(item) == set(fields.split()), "Invalid session fields")


def _clock(item: dict, start: int, end: int) -> tuple[int,int]:
    """Check clock measurements bracketing the session, in endpoint and lab UTC milliseconds."""
    checks = item["clock"]
    _require(isinstance(checks,list) and len(checks)==2, "Two clock samples required")
    offsets = []
    for pair in checks:
        _require(isinstance(pair,list) and len(pair)==2, "Missing clock pair")
        local, remote = pair
        _time(local)
        _time(remote)
        offsets.append(remote-local)
    _require(start-5*MINUTE <= checks[0][0] <= start and end <= checks[1][0] <= end+5*MINUTE,
             "Clock checks must bracket the recording")
    _require(max(map(abs,offsets)) <= 2000 and abs(offsets[1]-offsets[0]) <= 500,
             "Excessive clock skew or drift")
    return min(offsets),max(offsets)


def _events(doc: dict, session: str, start: int, end: int, offsets: tuple) -> tuple:
    """An explicit reviewed outcome is the only authority for escalation or its absence."""
    _shape(doc,"id outcome observed_risks events")
    outcome, risks, events = doc["outcome"],doc["observed_risks"],doc["events"]
    _require(doc["id"] == session and outcome in OUTCOMES and isinstance(events,list)
             and isinstance(risks,list) and all(isinstance(k,str) and k in POLICIES for k in risks)
             and len(set(risks)) == len(risks), "Invalid outcome or observation scope")
    if outcome == "unknown":
        _require(not risks and not events, "Unknown outcome cannot supply targets")
        return outcome,{},0
    _require(risks and (bool(events) == (outcome != "normal")), "Outcome contradicts recorded stages")
    times = {risk:[] for risk in risks+["escalation"]}
    last = -1
    for event in events:
        _shape(event,"risk lab_ms escalation")
        stamp,risk,escalates = event["lab_ms"],event["risk"],event["escalation"]
        _time(stamp)
        _require(risk in risks and type(escalates) is bool and stamp > last and
                 start <= stamp-offsets[1] <= stamp-offsets[0] < end, "Unordered or out-of-session event")
        times[risk].append(stamp)
        if escalates:
            times["escalation"].append(stamp)
        last = stamp
    _require(bool(times["escalation"]) == (outcome=="escalated"), "Unverified escalation")
    return outcome,times,len(set(e["risk"] for e in events))


def _coverage(db: sqlite3.Connection, meta: dict) -> list:
    """Include the entire label horizon when checking continuity and the source fingerprint."""
    start,end = meta["start"],meta["end"]
    rows = [tuple(r) for r in db.execute(f"""SELECT minute,session,flows,packets,bytes,review,
        ({learning.TRUSTED}) FROM learning_minutes WHERE minute>=? AND minute<? AND {learning.GOOD}
        AND review!='exclude' ORDER BY minute""",(start,end))]
    _require(len(rows)==(end-start)//MINUTE and len({r[1] for r in rows})==1
             and all(r[0]==start+i*MINUTE for i,r in enumerate(rows)),
             "Missing observation, capture issue or collector restart")
    _require(not db.execute("SELECT 1 FROM learning_gaps WHERE start_ms<? AND end_ms>? LIMIT 1",
                            (end,start)).fetchone(), "Capture gap in recording")
    if meta["outcome"]=="normal":
        _require(all(r[6] for r in rows), "Normal recording needs full owner review")
    elif meta["outcome"]!="unknown":
        _require(all(r[5]=="pending" for r in rows), "Conflict with prior normal review")
    if meta["split"]=="test" and db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='anomaly_models'").fetchone():
        _require(not db.execute("""SELECT 1 FROM anomaly_models,json_each(document,'$.minutes') m
                                  WHERE m.value>=? AND m.value<? LIMIT 1""",(start,end)).fetchone(),
                 "Holdout overlaps prior model development")
    return rows


def recheck(path: Path, sessions: list) -> None:
    """Reject revoked reviews, changed telemetry or a no-longer-independent holdout."""
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        for meta in sessions:
            _require(_digest(_coverage(db,meta)) == meta["snapshot"], "Recording changed since registration")


def _target(times: list[int], offsets: tuple[int,int], anchor: int) -> int | None:
    """Use (anchor, anchor + horizon]. Abstain on any unresolved boundary."""
    low, high = offsets
    # Source stamps are sorted. Only a stamp strictly inside both clock bounds is certain.
    certain = bisect_right(times, anchor+high)
    if certain < len(times) and times[certain] <= anchor+HORIZON_MS+low:
        return 1
    possible = bisect_right(times, anchor+low)
    if possible < len(times) and times[possible] <= anchor+HORIZON_MS+high:
        return None
    return 0


def read_sessions(ledger: Path, manifest: Path, directory: Path) -> Batch:
    """Read one endpoint's owner-approved manifest and independently produced outcome files."""
    plan = _read(manifest)
    _shape(plan,"schema authorized environment host_id sessions")
    _require(type(plan["schema"]) is int and plan["schema"]==1 and plan["authorized"] is True
             and plan["environment"]=="isolated_lab" and isinstance(plan["sessions"],list)
             and plan["sessions"] and isinstance(plan["host_id"],str) and plan["host_id"].strip(),
             "Expected an authorized isolated lab manifest")
    batch = Batch("sessions",_digest(plan),[])
    seen, campaigns, previous = set(),{},None
    with connect(ledger,read_only=True) as db:
        db.execute("BEGIN")
        for item in plan["sessions"]:
            _shape(item,"id campaign split start_ms end_ms clock sha256 reserved")
            sid,campaign,split = item["id"],item["campaign"],item["split"]
            _require(all(isinstance(s,str) and re.fullmatch("[a-f0-9]{32}",s) for s in (sid,campaign))
                     and sid not in seen and split in PARTITIONS, "Bad session identifier or partition")
            seen.add(sid)
            _require(item["reserved"] is (split=="test"), "Test sessions must be independently reserved")
            _require(campaigns.setdefault(campaign,split)==split, "Campaign crosses partitions")
            start,end = item["start_ms"],item["end_ms"]
            _require(_time(start)==start and _time(end)==end and end-start>HORIZON_MS+MINUTE,
                     "Expected aligned recording longer than the forecast horizon")
            if previous:
                _require(start>=previous["end"], "Overlapping or unordered sessions")
                if split!=previous["split"]:
                    _require(PARTITIONS.index(split)>PARTITIONS.index(previous["split"])
                             and start>=previous["end"]+HORIZON_MS, "Bad chronology or missing embargo")
            offsets = _clock(item,start,end)
            _require(isinstance(item["sha256"],str), "Expected pinned outcome")
            doc = _read(directory/(sid+".json"),item["sha256"])
            outcome,times,stages = _events(doc,sid,start,end,offsets)
            meta = dict(id=_digest(sid),campaign=_digest(campaign),split=split,start=start,end=end,
                        outcome=outcome,stages=stages,offsets=offsets)
            previous = meta
            batch.sessions.append(meta)
            batch.counts[outcome]+=1
            batch.counts["multi_stage"]+=int(stages>1)
            batch.counts["long_sessions"]+=int(end-start>=24*learning.HOUR)
            if outcome=="unknown":
                continue
            rows = _coverage(db,meta)
            observed = [tuple(r) for r in db.execute(f"""SELECT last_seen_ms/{MINUTE}*{MINUTE},
                host_id,COUNT(*),SUM(packet_count),SUM(byte_count) FROM network_events
                WHERE last_seen_ms>=? AND last_seen_ms<? GROUP BY 1,2 ORDER BY 1,2""",(start,end))]
            expected = [(r[0],plan["host_id"],*r[2:5]) for r in rows if r[2]]
            _require(observed and observed==expected, "Host or flow counts differ, or raw observations expired")
            meta["snapshot"] = _digest(rows)
            # Label only when every plausible clock offset gives the same verdict.
            before = len(batch.rows)
            for minute,_,flows,packets,size,*_ in rows:
                anchor = minute+MINUTE
                if anchor+HORIZON_MS >= end or not flows or not packets:
                    batch.counts["outside_coverage"]+=1
                    continue
                targets = {}
                for risk in times:
                    value = _target(times[risk],offsets,anchor)
                    if value is not None:
                        targets[risk] = value
                    else:
                        batch.counts["clock_ambiguous"]+=1
                if targets:
                    batch.rows.append(Sample(minute,start,flows,packets,size,targets))
            _require(len(batch.rows)>before, "No fully covered anchors in session")
    batch.labels_hash = _digest([s["sha256"] for s in plan["sessions"]])
    _require(batch.rows, "No known outcomes to import")
    LOG.info("Checked %d independent session documents",len(seen))
    return batch


def check_overlap(db: sqlite3.Connection, report: dict) -> None:
    """Reserve approved intervals, including horizons, against cross-version reuse."""
    def spans(info: dict) -> list:
        return info.get("sessions") or [dict(start=info["quality"]["first_ms"],
            end=info["quality"]["end_ms"]+info["horizon_ms"])]
    for row in db.execute("SELECT report FROM dataset_versions WHERE source!='cicids2017'"):
        old = json.loads(row[0])
        if "sessions" not in report and "sessions" not in old:
            continue
        for a in spans(report):
            for b in spans(old):
                _require(a["end"]+HORIZON_MS<=b["start"] or b["end"]+HORIZON_MS<=a["start"],
                         "Recording overlaps an existing version or embargo")
                if "id" in a and "id" in b:
                    _require(a["id"]!=b["id"] and a["campaign"]!=b["campaign"],
                             "Recording or campaign already registered")


def _windows(rows: list, target: str) -> tuple[list,list]:
    """Use only current and preceding observations in the same recording for each anchor."""
    from .tuning import current

    train, validation = [], []
    prior = {}
    rule = current["port_scan"]
    for minute,group,part,flows,packets,size,encoded in rows:
        if part not in ("train","validation"):
            continue
        key = (part,group)
        # Aggregate counts can suggest a burst but cannot establish a scan.
        burst = flows >= rule["min_ports"] and packets <= flows*rule["max_probe_packets"]
        age = 0 if burst else 1 if prior.get(key)==minute-MINUTE else 2
        if burst:
            prior[key] = minute
        labels = json.loads(encoded)
        if target in labels:
            features = [flows,packets,size,age,int(burst)] if target=="port_scan" else [flows,packets,size]
            (train if part=="train" else validation).append((group,features,labels[target]))
    return train,validation


def _metrics(actual: list, predicted: list) -> dict:
    """Report false alerts and missed positives even when the deployment gate rejects a fit."""
    counts = Counter(zip(actual,predicted))
    tp,fp,fn,tn = (counts[pair] for pair in ((1,1),(0,1),(1,0),(0,0)))
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=tp/(tp+fp) if tp+fp else None,
                recall=tp/(tp+fn),fpr=fp/(tn+fp),f1=2*tp/(2*tp+fp+fn),
                balanced_accuracy=(tp/(tp+fn)+tn/(tn+fp))/2)


def _warning_policy(anchors: list, predictions: list) -> tuple[list, list, list]:
    """Require continuous coverage and persistent votes. A warning never extends its own expiry."""
    eligible,confirmed,issued = [],[],[]
    previous = None
    coverage = streak = expiry = 0
    for (group,at),hit in zip(anchors,predictions,strict=True):
        if previous != (group,at-MINUTE):
            coverage = streak = expiry = 0
        previous = group,at
        coverage += MINUTE
        streak = streak+1 if hit else 0
        eligible.append(coverage>=HORIZON_MS)
        confirmed.append(eligible[-1] and streak>=3)
        issued.append(confirmed[-1] and at>=expiry)
        if issued[-1]:
            expiry = at+HORIZON_MS
    return eligible,confirmed,issued


def _persistent_votes(anchors: list, votes: list, bursts: list, *,
                      adaptive: bool = False, delivery_votes: int = 1) -> tuple[list, list, list]:
    """Require more agreement after clustered bursts. Never use future event times."""
    if type(delivery_votes) is not int or delivery_votes not in (1, 2, 3):
        raise ValueError("Unsupported delivery confirmation length")
    ready, confirmed, issued = [], [], []
    previous = None
    coverage = streak = expiry = agreement = 0
    active = dipped = False
    last_burst = None
    required = HORIZON_MS//2
    for (group, at), vote, burst in zip(anchors, votes, bursts, strict=True):
        if previous != (group, at-MINUTE):
            coverage = streak = expiry = agreement = 0
            active = dipped = False
            last_burst = None
        previous = group, at
        if last_burst is None or at-last_burst > 2*HORIZON_MS:
            last_burst = None
            required = HORIZON_MS//2
        if adaptive and burst:
            required = HORIZON_MS//4 if last_burst is None else 3*HORIZON_MS//4
            last_burst = at
        coverage += MINUTE
        ready.append(coverage >= HORIZON_MS//2)
        streak = streak+MINUTE if vote and not burst else 0
        if burst or (not vote and dipped):
            active = False
        if ready[-1] and streak >= required:
            active = True
        dipped = not vote
        confirmed.append(active)
        # A fresh, contiguous vote must still support delivery. Never backdate the call.
        agreement = agreement + 1 if active and vote else 0
        issued.append(agreement >= delivery_votes and at >= expiry)
        if issued[-1]:
            expiry = at+HORIZON_MS
    return ready, confirmed, issued


def _warnings(anchors: list, votes: list, actual: list, events: dict | None,
              *, bursts: list | None = None, adaptive: bool = False, delivery_votes: int = 1) -> dict:
    """Score every positive window missed, including warm-up. Count notifications separately."""
    ready,confirmed,issued = (_warning_policy(anchors,votes) if bursts is None
                              else _persistent_votes(anchors,votes,bursts,adaptive=adaptive,delivery_votes=delivery_votes))
    calls = [anchor for anchor,fire in zip(anchors,issued,strict=True) if fire]
    good = sum(label for label,fire in zip(actual,issued,strict=True) if fire)
    result = dict(windows=_metrics(actual,confirmed),warmup=ready.count(False),
                  warmup_positives=sum(y for y,r in zip(actual,ready) if not r),
                  warnings=len(calls),correct_warnings=good,false_warnings=len(calls)-good)
    if events is not None:
        def matched(offset: int) -> list:
            """Shift annotations only for a sensitivity check with fixed predictions."""
            return [max((stamp+offset-at for g,at in calls if g==group
                         and at<stamp+offset<=at+HORIZON_MS),default=0)
                    for group in {g for g,_ in anchors} for stamp in events[group]]
        leads = matched(0)
        seconds = sorted(n/1000 for n in leads if n)
        sensitivity = {}
        for offset in (-2,-1,0,1,2):
            shifted = matched(offset*MINUTE)
            unmatched = sum(not any(at < t+offset*MINUTE <= at+HORIZON_MS for t in events[group])
                            for group,at in calls)
            sensitivity[str(offset)] = dict(warned=len(shifted)-shifted.count(0),
                missed=shifted.count(0),false_warnings=unmatched,
                minimum_lead_seconds=min(shifted)/1000 if shifted and all(shifted) else None)
        # A single call must cover the entire continuous annotation interval, including both ends.
        margin = 2*MINUTE
        robust = sum(any(g == group and at < stamp-margin and stamp+margin <= at+HORIZON_MS
                         for g,at in calls)
                     for group in {g for g,_ in anchors} for stamp in events[group])
        result.update(events=len(leads),warned_events=sum(bool(n) for n in leads),
                      robust_events_120s=robust,
                      missed_events=leads.count(0),lead_seconds=seconds,
                      median_lead_seconds=median(seconds) if seconds else None,
                      over_one_minute=sum(n>MINUTE for n in leads),
                      timing_sensitivity=sensitivity,
                      shifted_events_warned={k:sensitivity[k]["warned"] for k in ("-1","1")})
    return result


def curve(registry: Path, version: str, target: str, ledger: Path, *, labels: Path | None = None) -> dict:
    """Compare chronological training prefixes on validation only, without deploying models."""
    from sklearn.ensemble import RandomForestClassifier
    from .datasets import _read_version

    with connect(registry,read_only=True) as db:
        db.execute("BEGIN")
        info,rows = _read_version(db,version)
    _require(info["task"]=="forecast" and target in info["quality"]["labels"], "Unknown forecast target")
    if info["source"]=="sessions":
        recheck(ledger,[s for s in info["sessions"] if s["outcome"]!="unknown"])
    train,validation = _windows(rows,target)
    anchors = [(group,minute+MINUTE) for minute,group,part,*data in rows
               if part=="validation" and target in json.loads(data[-1])]
    events = None
    if labels is not None:
        from .dataset_sources import digest
        from .forecast import load_recordings
        _require(info["source"]=="lab" and target=="port_scan" and digest(labels)==info["labels_sha256"],
                 "Require the matching historical scan annotations")
        groups = {g for g,_ in anchors}
        events = {rec.start:rec.times[target] for rec in load_recordings(labels)
                  if rec.start in groups and target in rec.times}
        _require(events.keys()==groups and digest(labels)==info["labels_sha256"],"Invalid annotation coverage")
    _require(train and validation, "Training and validation recordings required")
    groups = list(dict.fromkeys(r[0] for r in train))
    _require(max(groups)<min(r[0] for r in validation), "Interleaved learning curve groups")
    points = []
    actual = [r[2] for r in validation]
    for i,group in enumerate(groups,1):
        selected = [r for r in train if r[0]<=group]
        point = dict(sessions=i,train=len(selected),validation=len(actual))
        points.append(point)
        if len({r[2] for r in selected})<2 or len(set(actual))<2:
            point["status"] = "single_class"
            continue
        def measure(cols: slice, threshold: float, baseline: bool=False) -> tuple[dict,list]:
            model = RandomForestClassifier(n_estimators=64 if baseline else 128,random_state=42,
                min_samples_leaf=1 if baseline else 4,n_jobs=1,class_weight="balanced")
            model.fit([r[1][cols] for r in selected],[r[2] for r in selected])
            features = [r[1][cols] for r in validation]
            pred = model.predict(features) if baseline else model.predict_proba(features)[:,1]>=threshold
            return _metrics(actual,pred.tolist()),pred.tolist()
        raw,_ = measure(slice(0,3),0.5,True)
        point.update(status="ok",**raw)
        if target=="port_scan":
            candidate,votes = measure(slice(None),0.75)
            timing,_ = measure(slice(3,4),0.5)
            bursts = [r[1][-1] for r in validation]
            previous = _warnings(anchors,votes,actual,events,bursts=bursts)
            immediate = _warnings(anchors,votes,actual,events,bursts=bursts,adaptive=True)
            verified = _warnings(anchors,votes,actual,events,bursts=bursts,adaptive=True,delivery_votes=2)
            review = _warnings(anchors,votes,actual,events,bursts=bursts,adaptive=True,delivery_votes=3)
            guarded = review["windows"]
            late = events is not None and (
                review["warned_events"] < previous["warned_events"] or
                review["robust_events_120s"] < verified["robust_events_120s"] or
                any(row["warned"] < baseline["timing_sensitivity"][key]["warned"] or
                    row["false_warnings"] > baseline["timing_sensitivity"][key]["false_warnings"]
                    for baseline in (verified, immediate) for key,row in review["timing_sensitivity"].items()) or
                (review["median_lead_seconds"] or 0) < (previous["median_lead_seconds"] or 0))
            point.update(guarded,original=raw,unguarded=candidate,burst_timing=timing,score_cutoff=0.75,
                         notification_review=review,previous_policy=verified,immediate_policy=immediate,fixed_policy=previous,
                         initial_guard=_warnings(anchors,votes,actual,events),
                         decision="reject" if late or review["false_warnings"]>min(
                             p["false_warnings"] for p in (previous,immediate,verified)) or
                         guarded["fpr"]>0.2 or guarded["recall"]<0.5 or
                         guarded["fp"]>previous["windows"]["fp"] or
                         guarded["fn"]>previous["windows"]["fn"] or guarded["balanced_accuracy"]<=
                         max(raw["balanced_accuracy"],timing["balanced_accuracy"]) else "review_only")
    return dict(version=version,target=target,points=points,holdout_scored=False,
                scope="historical_only" if info["source"]=="lab" else "validation_only")


def audit(registry: Path, version: str, labels: Path, directories: list[Path], ledger: Path) -> dict:
    """Reconcile older paired logs against pinned labels without granting trusted status."""
    from datetime import datetime, timezone
    from .datasets import _read_version
    from .dataset_sources import digest
    from .forecast import load_recordings

    with connect(registry,read_only=True) as db:
        db.execute("BEGIN")
        info,rows = _read_version(db,version)
    _require(info["source"]=="lab" and digest(labels)==info["labels_sha256"],"Mismatched legacy annotations")
    recordings = load_recordings(labels)
    _require(digest(labels)==info["labels_sha256"],"Annotations changed")
    runs,duplicate = {},0
    for directory in directories:
        metadata,truth = [{p.stem:p for p in (directory/sub).glob("*.json")}
                          for sub in ("metadata","ground_truth")]
        _require(metadata and metadata.keys()==truth.keys(),"Unpaired lab runs")
        for key,path in metadata.items():
            a,b = _read(path),_read(truth[key])
            _require(a.get("run_id")==b.get("run_id")==key and a.get("environment")=="isolated_lab"
                     and a.get("mode")==b.get("mode")=="remote" and b.get("outcome")=="completed"
                     and a.get("scenario")==b.get("scenario")=="port-scan","Inconsistent legacy metadata")
            try:
                stamp = datetime.fromisoformat(a["created_at"].replace("Z","+00:00"))
                _require(stamp.tzinfo is not None,"Legacy clock lacks timezone")
                at = int(stamp.astimezone(timezone.utc).timestamp()*1000)
            except (KeyError,ValueError,TypeError,AttributeError):
                raise ValueError("Invalid legacy timestamp") from None
            row = at,_digest([a,b])
            if key in runs:
                _require(runs[key]==row,"Conflicting duplicate run")
                duplicate+=1
            runs[key]=row
    expected = sorted(t for rec in recordings for t in rec.times.get("port_scan",()))
    actual = sorted(t for t,_ in runs.values())
    _require(len(expected)==len(actual) and actual,"Missing legacy labels")
    offsets = [x-y for x,y in zip(expected,actual)]
    _require(max(offsets)==min(offsets),"Inconsistent recording clock offsets")
    missing = []
    for rec in recordings:
        first = (rec.start+MINUTE-1)//MINUTE*MINUTE
        eligible = set(range(first,rec.end-HORIZON_MS-MINUTE+1,MINUTE))
        retained = {r[0] for r in rows if r[1]==rec.start}
        _require(retained<=eligible, "Minute outside annotation coverage")
        missing.append(len(eligible-retained))
    with connect(ledger,read_only=True) as db:
        normal = [r[0] for r in db.execute(f"""SELECT COUNT(*) FROM (
            SELECT session,minute-{MINUTE}*ROW_NUMBER() OVER(PARTITION BY session ORDER BY minute) AS block
            FROM learning_minutes WHERE {learning.TRUSTED}) GROUP BY session,block ORDER BY block""")]
    return dict(runs=len(actual),duplicate_runs=duplicate,recordings=len(recordings),offset_ms=offsets[0],
                missing_candidate_minutes=missing,registered_minutes=len(rows),reviewed_normal_minutes=sum(normal),
                normal_period_lengths=normal,
                independent_holdout=False,clock_verified=False,authorization_verified=False,
                scope="historical_only",outcomes={"port_scan":len(actual)})
