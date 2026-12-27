"""Session imports, clock guards, cross-dataset isolation and offline curve checks."""

import hashlib
import json
from datetime import datetime, timezone

import pytest
import yaml

from netsentry import datasets, learning, truth
from netsentry.database import connect
from netsentry.dataset_sources import Batch, Sample
from netsentry.settings import DEFAULT_CONFIG, load_settings
from netsentry.storage import Observation, store_observations
from scripts.datasets import main

T,M = 1800000000000,learning.MINUTE


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def setup(tmp_path,monkeypatch):
    settings = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    settings["database"]["path"] = str(tmp_path/"primary.db")
    config = tmp_path/"settings.yaml"
    config.write_text(yaml.safe_dump(settings),encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG",str(config))
    ledger = learning.location(load_settings())
    learning.initialize(ledger)
    manifest = tmp_path/"approval.json"
    plan = dict(schema=1,authorized=True,environment="isolated_lab",host_id="local-test",sessions=[])
    with connect(ledger) as db:
        for i,(split,outcome) in enumerate([("train","normal"),("train","escalated"),
                ("validation","suspicious"),("validation","escalated"),("test","escalated"),("test","unknown")]):
            at = T+i*40*M
            end = at+24*M
            sid = f"{i:032x}"
            events = []
            if outcome in ("escalated","suspicious"):
                events.append(dict(risk="port_scan",lab_ms=at+6*M+100,escalation=False))
            if outcome=="escalated":
                events.append(dict(risk="brute_force",lab_ms=at+12*M+100,escalation=True))
            doc = dict(id=sid,outcome=outcome,events=events,
                       observed_risks=[] if outcome=="unknown" else ["port_scan","brute_force"])
            plan["sessions"].append(dict(id=sid,campaign=f"{i+100:032x}",split=split,start_ms=at,end_ms=end,
                clock=[[at,at+100],[end,end+100]],sha256=write(tmp_path/(sid+".json"),doc),reserved=split=="test"))
            if outcome=="unknown":
                continue
            for minute in range(at,end,M):
                store_observations(db,"local-test","wifi",[Observation(minute+1000,"192.0.2.1",1234,
                                    "192.0.2.2",80,"TCP",60,"outbound",2)])
                db.execute("""INSERT INTO learning_minutes(minute,session,flows,packets,bytes,analyzed,
                    observed_ms,review) VALUES(?,?,1,1,60,1,60000,?)""",
                    (minute,i+1,"normal" if outcome=="normal" else "pending"))
    write(manifest,plan)
    return ledger,manifest,tmp_path


def test_import_export_curve_and_revocation(setup,capsys):
    ledger,manifest,folder = setup
    args = ["sessions",str(manifest),str(folder)]
    assert main(args)==0
    preview = json.loads(capsys.readouterr().out)
    registry = datasets.location(load_settings())
    assert not registry.exists()
    assert main(args+["--name","run-recordings"])==0
    result = json.loads(capsys.readouterr().out)
    assert preview==result and result["split_ready"]
    assert "local-test" not in json.dumps(result)
    assert result["counts"]["multi_stage"]==3 and result["counts"]["unknown"]==1
    assert result["quality"]["minutes"]==65
    version = result["version"]
    assert main(["curve",version,"escalation"])==0
    chart = json.loads(capsys.readouterr().out)
    assert not chart["holdout_scored"] and chart["points"][0]["status"]=="single_class"
    assert chart["points"][1]["validation"]==26 and chart["points"][1]["status"]=="ok"
    out = folder/"test.jsonl"
    assert datasets.export(registry,version,"test",out,ledger=ledger)==13
    examples = [json.loads(line) for line in out.read_text().splitlines()]
    assert [r["targets"]["escalation"] for r in examples]==[0]+[1]*10+[0,0]
    assert all(set(r["features"])=={"packets","flows","bytes"} for r in examples)
    assert main(args+["--name","run-recordings"])==0
    with connect(ledger) as db:
        db.execute("UPDATE learning_minutes SET review='exclude' WHERE minute=?",(T+23*M,))
    with pytest.raises(ValueError):
        datasets.export(registry,version,"test",folder/"invalid.jsonl",ledger=ledger)
    assert not (folder/"invalid.jsonl").exists()


@pytest.mark.parametrize("change",["owner","clock","campaign","overlap","embargo","hash","drift",
                                    "reserved","host","identity","labels","event","duplicates"])
def test_bad_authority_or_clock_fails_closed(setup,change):
    ledger,manifest,folder = setup
    plan = json.loads(manifest.read_text())
    items = plan["sessions"]
    if change=="owner":
        plan["authorized"]=1
    elif change=="host":
        plan["host_id"]="elsewhere"
    elif change=="campaign":
        items[2]["campaign"]=items[0]["campaign"]
    elif change=="overlap":
        items[1]["start_ms"]=T
    elif change=="embargo":
        items[2]["start_ms"]=items[1]["end_ms"]+M
    elif change=="hash":
        items[0]["sha256"]="0"*64
    elif change=="clock":
        items[0]["clock"][0][1]+=3000
    elif change=="drift":
        items[0]["clock"][0][1]+=600
    elif change=="reserved":
        items[4]["reserved"]=False
    elif change=="duplicates":
        items[-1]["id"]=items[0]["id"]
    else:
        path = folder/(items[1]["id"]+".json")
        doc = json.loads(path.read_text())
        if change=="labels":
            doc["events"][1]["escalation"]=False
        elif change=="identity":
            doc["id"]=items[0]["id"]
        else:
            doc["events"][1]["lab_ms"]=items[1]["end_ms"]+100
        items[1]["sha256"]=write(path,doc)
    write(manifest,plan)
    with pytest.raises(ValueError):
        truth.read_sessions(ledger,manifest,folder)


@pytest.mark.parametrize("fault",["restart","drop","absent","gap","holdout","expired","drift"])
def test_missing_observations_or_previous_model(setup,fault):
    ledger,manifest,folder = setup
    with connect(ledger) as db:
        if fault=="expired":
            db.execute("DELETE FROM network_events WHERE last_seen_ms=?",(T+M+1000,))
        elif fault=="drift":
            db.execute("UPDATE learning_minutes SET packets=packets+1 WHERE minute=?",(T+M,))
        elif fault=="restart":
            db.execute("UPDATE learning_minutes SET session=99 WHERE minute=?",(T+M,))
        elif fault=="drop":
            db.execute("UPDATE learning_minutes SET issue='capture_loss' WHERE minute=?",(T+23*M,))
        elif fault=="absent":
            db.execute("DELETE FROM learning_minutes WHERE minute=?",(T+3*M,))
        elif fault=="gap":
            db.execute("INSERT INTO learning_gaps(start_ms,end_ms,reason) VALUES(?,?,'paused')",(T,T+1))
        else:
            db.execute("CREATE TABLE anomaly_models(document TEXT)")
            db.execute("INSERT INTO anomaly_models VALUES(?)",(json.dumps({"minutes":[T+160*M]}),))
    with pytest.raises(ValueError):
        truth.read_sessions(ledger,manifest,folder)


def test_cross_version_quarantine_and_clock_uncertainty(setup):
    ledger,manifest,folder = setup
    batch = truth.read_sessions(ledger,manifest,folder)
    registry = datasets.location(load_settings())
    datasets.register(registry,"checked",batch)
    other = Batch("historical","a"*64,[Sample(T+22*M,T,2,3,4)])
    with pytest.raises(ValueError,match="overlap"):
        datasets.register(registry,"replay",other)
    assert len(datasets.catalog(registry))==1
    assert truth._target([T+100],(0,200),T) is None
    assert truth._target([T+10*M],(0,0),T)==1
    assert truth._target([T],(0,0),T)==0
    assert truth._target([T+10*M+100],(0,200),T) is None
    assert truth._target([T+100,T+M],(0,200),T)==1
    assert truth._target([T+100,T+10*M+100],(0,200),T) is None


def test_legacy_audit_with_duplicate_and_missing_minutes(setup,tmp_path):
    ledger,_,_ = setup
    root = tmp_path/"old"
    labels = tmp_path/"labels.json"
    digest = write(labels,{"recordings":[dict(host_id="local-test",start_ms=T,end_ms=T+14*M,
        observed_risks=["port_scan"],events=[dict(risk="port_scan",at_ms=T+2000)])]})
    for name in ("metadata","ground_truth"):
        (root/name).mkdir(parents=True)
    base = dict(run_id="a",mode="remote",scenario="port-scan")
    write(root/"metadata/a.json",dict(base,environment="isolated_lab",
          created_at=datetime.fromtimestamp(T/1000,timezone.utc).isoformat()))
    write(root/"ground_truth/a.json",dict(base,outcome="completed"))
    registry = datasets.location(load_settings())
    batch = Batch("lab","d"*64,[Sample(T,T,1,2,3,{"port_scan":0})],labels_hash=digest)
    version = datasets.register(registry,"historical-lab",batch)["version"]
    report = truth.audit(registry,version,labels,[root,root],ledger)
    assert report["runs"]==report["duplicate_runs"]==1
    assert report["offset_ms"]==2000 and report["missing_candidate_minutes"]==[3]
    assert not report["clock_verified"] and not report["independent_holdout"]


def test_day_long_session_and_dashboard(setup):
    """Retain a full day, preserving minute boundaries and the final label horizon."""
    from streamlit.testing.v1 import AppTest
    ledger,manifest,folder = setup
    plan = json.loads(manifest.read_text())
    item = plan["sessions"][0]
    plan["sessions"] = [item]
    start = T+1440*M
    end = start+1440*M
    item.update(start_ms=start,end_ms=end,clock=[[start,start],[end,end]])
    write(manifest,plan)
    with connect(ledger) as db:
        db.executemany("""INSERT INTO learning_minutes(minute,session,flows,packets,bytes,analyzed,
            observed_ms,review) VALUES(?,99,1,1,60,1,60000,'normal')""",((t,) for t in range(start,end,M)))
        store_observations(db,"local-test","wifi",[Observation(t+1,"192.0.2.1",1234,
                           "192.0.2.2",80,"TCP",60,"outbound",2) for t in range(start,end,M)])
    batch = truth.read_sessions(ledger,manifest,folder)
    assert len(batch.rows)==1429 and batch.counts["long_sessions"]==1
    registry = datasets.location(load_settings())
    result = datasets.register(registry,"long-recording",batch)
    assert not result["split_ready"] and list(result["partitions"])==["train"]
    app = AppTest.from_string("from netsentry import dashboard as d\nd.dataset_view(d.load_settings())",
                              default_timeout=40).run()
    assert not app.exception and len(app.dataframe)==3 and app.warning
    assert "preassigned" in app.warning[0].value


def test_context_is_causal_and_isolated_from_other_recordings_and_holdout():
    def row(at,group,part,n):
        return (at,group,part,n,n,60*n,'{"port_scan":0}')
    train,val = truth._windows([row(T,1,"train",30),row(T+M,1,"train",2),
        row(T+2*M,1,"train",2),row(T+3*M,1,"train",30),row(T+4*M,2,"validation",1),
        row(T+5*M,3,"test",100)],"port_scan")
    assert [r[1][3] for r in train]==[0,1,2,0]
    assert len(val)==1 and val[0][1][3]==2
    assert truth._metrics([0,0,1,1],[0,0,0,0])["fn"]==2


def test_curve_preserves_original_and_rejects_high_false_positive_rate(setup):
    ledger,manifest,folder = setup
    registry = datasets.location(load_settings())
    version = datasets.register(registry,"checked",truth.read_sessions(ledger,manifest,folder))["version"]
    result = truth.curve(registry,version,"port_scan",ledger)
    point = result["points"][-1]
    assert point["decision"]=="reject" and not result["holdout_scored"]
    with pytest.raises(ValueError,match="matching historical"):
        truth.curve(registry,version,"port_scan",ledger,labels=manifest)
    for stats in (point,point["original"],point["unguarded"],point["burst_timing"]):
        assert stats["tp"]+stats["fn"]+stats["fp"]+stats["tn"]==point["validation"]


def test_warning_policy_causality_expiry_and_resets():
    anchors = [(T,T+i*M) for i in range(1,22)]
    eligible,positive,issued = truth._warning_policy(anchors,[True]*21)
    assert not any(eligible[:9]) and all(positive[9:])
    assert [i for i,b in enumerate(issued,1) if b]==[10,20]
    ready,_,_ = truth._warning_policy(anchors[:12]+anchors[13:],[True]*20)
    assert not ready[-1]
    ready,_,_ = truth._warning_policy(anchors+[(T+22*M,T+22*M)],[True]*22)
    assert not ready[-1]
    votes = [True]*9+[False]+[True]*11
    _,confirmed,warnings = truth._warning_policy(anchors,votes)
    assert not any(confirmed[:12]) and warnings[12]
    review = truth._warnings(anchors,votes,[0]*12+[1]*9,{T:[T+13*M,T+23*M]})
    assert review["warned_events"]==1 and review["missed_events"]==1
    assert review["lead_seconds"]==[600] and review["correct_warnings"]==1
    assert review["windows"]["tp"]==9


def test_warning_scoring_does_not_hide_warmup_misses():
    anchors = [(T,T+i*M) for i in range(1,14)]
    report = truth._warnings(anchors,[True]*13,[1]*9+[0]*4,None)
    assert report["warmup_positives"]==report["windows"]["fn"]==9
    assert report["false_warnings"]==1 and report["windows"]["fp"]==4


def test_persistent_votes_are_causal_and_a_dip_never_renews_a_warning():
    anchors = [(T,T+i*M) for i in range(21)]
    votes = [True]*14+[False,True,False,False]+[True]*3
    bursts = [False]*len(votes)
    ready,active,issued = truth._persistent_votes(anchors,votes,bursts)
    assert not any(ready[:4]) and all(ready[4:])
    assert [i for i,fire in enumerate(issued) if fire]==[4,15]
    assert all(active[4:17]) and not any(active[17:])
    for i in range(len(votes)):
        prefix = truth._persistent_votes(anchors[:i],votes[:i],bursts[:i])
        assert prefix == (ready[:i],active[:i],issued[:i])
    bursts[5] = True
    _,active,_ = truth._persistent_votes(anchors,votes,bursts)
    assert active[4] and not any(active[5:10]) and active[10]


def test_persistent_votes_reset_on_gap_or_new_recording():
    anchors = [(T,T+i*M) for i in range(6)]
    for at in ([(T,T+7*M)],[(T+M,T+6*M)]):
        ready,active,issued = truth._persistent_votes(anchors+at,[True]*7,[False]*7)
        assert ready[5] and not ready[-1] and not active[-1] and not issued[-1]
    review = truth._warnings(anchors,[True]*6,[1]*4+[0]*2,None,bursts=[False]*6)
    assert review["warmup_positives"]==review["windows"]["fn"]==4
    assert review["windows"]["fp"]==2 and review["false_warnings"]==1


def test_adaptive_confirmation_uses_only_prior_bursts_and_resets():
    anchors = [(T,T+i*M) for i in range(45)]
    votes = [True]*45
    bursts = [i in (5,15,37) for i in range(45)]
    check = truth._persistent_votes(anchors,votes,bursts,adaptive=True)
    ready,active,issued = check
    assert not any(active[:4]) and active[4] and not any(active[5:8]) and active[8]
    assert not any(active[15:23]) and active[23]
    assert not any(active[37:40]) and active[40]
    assert issued[4] and not issued[8]
    for i in range(45):
        assert truth._persistent_votes(anchors[:i],votes[:i],bursts[:i],adaptive=True)==tuple(
            part[:i] for part in check)
    fresh = truth._persistent_votes(anchors[:16]+anchors[17:],votes[:-1],bursts[:-1],adaptive=True)
    assert fresh[1][20] and not fresh[1][19]


def test_warning_lead_and_clock_sensitivity_are_evaluation_only():
    anchors = [(T,T+i*M) for i in range(9)]
    report = truth._warnings(anchors,[True]*9,[0]*4+[1]*5,{T:[T+14*M]},bursts=[False]*9,adaptive=True)
    assert report["median_lead_seconds"]==600 and report["over_one_minute"]==1
    assert report["shifted_events_warned"]=={"-1":1,"1":0}
    missed = truth._warnings(anchors,[False]*9,[0]*4+[1]*5,{T:[T+14*M]},bursts=[False]*9,adaptive=True)
    assert missed["median_lead_seconds"] is None and missed["windows"]["fn"]==5


def test_verified_delivery_requires_fresh_votes_and_keeps_exact_expiry():
    anchors = [(T,T+i*M) for i in range(17)]
    def deliver(votes,bursts):
        return truth._persistent_votes(anchors,votes,bursts,adaptive=True,delivery_votes=2)[2]
    sent = deliver([True]*17,[False]*17)
    assert [i for i,fire in enumerate(sent) if fire]==[5,15]
    assert not any(deliver([True]*5+[False]*12,[False]*17))
    assert not deliver([True]*17,[False]*5+[True]+[False]*11)[5]
    sent = deliver([True]*5+[False]+[True]*11,[False]*17)
    assert sent[7] and not any(sent[:7])
    for i in range(1,17):
        assert truth._persistent_votes(anchors[:i],[True]*i,[False]*i,adaptive=True,
                                       delivery_votes=2)[2]==[j in (5,15) for j in range(i)]


def test_verified_warning_shift_bounds_and_recording_isolation():
    anchors = [(T,T+i*M) for i in range(6)]
    result = truth._warnings(anchors,[True]*6,[0]*4+[1]*2,{T:[T+14*M]},
                             bursts=[False]*6,adaptive=True,delivery_votes=2)
    assert result["lead_seconds"]==[540]
    assert result["shifted_events_warned"]=={"-1":1,"1":1}
    assert result["timing_sensitivity"]["1"]["minimum_lead_seconds"]==600
    assert result["timing_sensitivity"]["2"]["false_warnings"]==1
    for last in ((T+5*M,T+5*M),(T,T+6*M)):
        assert not any(truth._persistent_votes(anchors[:5]+[last],[True]*6,[False]*6,
                                                adaptive=True,delivery_votes=2)[2])


def test_three_vote_delivery_restarts_and_never_backdates():
    anchors = [(T,T+i*M) for i in range(18)]
    def delivered(rows, votes, bursts):
        return truth._persistent_votes(rows,votes,bursts,adaptive=True,delivery_votes=3)[2]
    votes, bursts = [True]*18, [False]*18
    sent = delivered(anchors,votes,bursts)
    assert [i for i,fire in enumerate(sent) if fire] == [6,16]
    for size in range(1,19):
        assert delivered(anchors[:size],votes[:size],bursts[:size]) == sent[:size]
    for last in ((T+6*M,T+6*M),(T,T+7*M)):
        assert not any(delivered(anchors[:6]+[last],votes[:7],bursts[:7]))
    assert not any(delivered(anchors[:7],votes[:7],[False]*6+[True]))
    assert delivered(anchors,votes[:6]+[False]+votes[7:],bursts).index(True) == 9
    with pytest.raises(ValueError):
        truth._persistent_votes(anchors,votes,bursts,delivery_votes=0)


def test_continuous_margin_needs_one_warning_for_both_endpoints():
    anchors = [(T,T+i*M) for i in range(17)]
    def report(stamp):
        return truth._warnings(anchors,[True]*17,[0]*7+[1]*10,{T:[stamp]},
                               bursts=[False]*17,adaptive=True,delivery_votes=3)
    assert report(T+14*M)["robust_events_120s"] == 1
    assert report(T+8*M)["robust_events_120s"] == 0
    assert report(T+8*M+1)["robust_events_120s"] == 1
    split = report(T+15*M)
    assert all(r["warned"] == 1 for r in split["timing_sensitivity"].values())
    assert split["robust_events_120s"] == 0
