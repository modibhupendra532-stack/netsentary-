"""Exercise development comparisons and operator decisions in isolated registries."""

import json
from dataclasses import replace

import pytest

from netsentry import anomaly, datasets, model_registry
from netsentry.database import connect
from netsentry.dataset_sources import Batch, Sample
from netsentry.settings import load_settings
from tests.test_anomaly import M, T, append, ledger
from tests.test_session_forecast import local, session_evidence
from training import center


def register(cfg, reverse=False):
    samples = []
    for i in range(4):
        start = T+100*M*i
        for j in range(30):
            outcome = int(j>=15)
            if i==3 and reverse:
                outcome = 1-outcome
            samples.append(Sample(start+j*M,start,1+j%2,10+j,60+j*30,{"port_scan":outcome}))
    batch = Batch("lab","a"*64,samples,labels_hash="b"*64)
    return datasets.register(datasets.location(cfg),"lab-check",batch)["version"]


def test_frozen_development_comparison_and_history(local,tmp_path,capsys):
    cfg = load_settings()
    assert center.catalog(cfg)==[] and center.history(cfg)==[]
    dataset = register(cfg)
    choices, = center.catalog(cfg)
    assert choices["targets"]==["port_scan"] and choices["counts"]=={"train":60,"validation":30}
    progress = []
    result = center.run(cfg,"random_forest",dataset,trees=32,progress=lambda i,_:progress.append(i))
    assert progress==sorted(progress) and progress[-1]==100
    assert result["status"]=="offline" and not result["holdout_scored"]
    assert result["recipe"]["confirmation"] == "adaptive-v3"
    assert sum(result["metrics"][k] for k in ("tp","tn","fp","fn"))==30
    alt = replace(cfg,database=replace(cfg.database,path=tmp_path/"other"/"local.db"))
    second = center.run(alt,"random_forest",register(alt,True),trees=32)
    assert second["metrics"]==result["metrics"] and second["baseline"]==result["baseline"]
    assert center.main(["compare",dataset,"port_scan","--model","extra_trees","--trees","32"])==0
    extra = json.loads(capsys.readouterr().out)
    assert extra["version"]!=result["version"]
    assert center.main(["report",str(result["run"])])==0
    assert json.loads(capsys.readouterr().out)==result
    assert len(center.history(cfg))==2
    with pytest.raises(ValueError):
        center.control(cfg,"session","approve",result["version"])
    assert not model_registry.active_session()


def test_failed_jobs_are_safe_and_tampered_reports_stop(local):
    cfg = load_settings()
    dataset = register(cfg)
    invalid = center.run(cfg,"random_forest",dataset,target="unknown")
    assert invalid["status"]=="failed" and "unknown" not in json.dumps(invalid)
    with connect(datasets.location(cfg)) as db:
        db.execute("UPDATE dataset_samples SET packets=999")
    assert center.run(cfg,"extra_trees",dataset)["status"]=="failed"
    with connect(center._location(cfg)) as db:
        db.execute("UPDATE training_runs SET report='{}'")
    with pytest.raises(ValueError,match="Changed"):
        center.history(cfg)


def test_development_targets_do_not_depend_on_test_labels():
    both = {"labels":{"port_scan":{"single_class":False}}}
    missing = {"labels":{"port_scan":{"single_class":True}}}
    info = dict(source="lab",quality=both,partitions=dict(train=both,validation=both,test=missing))
    assert center.readiness(info)["ready"]
    info["partitions"]["validation"] = missing
    assert not center.readiness(info)["ready"]
    assert not center.readiness(dict(info,source="historical"))["ready"]


def test_anomaly_training_window_and_rollback(ledger,monkeypatch,tmp_path):
    monkeypatch.setenv(model_registry.MODEL_DIRECTORY_ENV,str(tmp_path/"models"))
    cfg = load_settings()
    append(ledger,0,125)
    assert center.run(cfg,"anomaly","",interval=(T,T+79*M))["status"]=="failed"
    assert center.run(cfg,"anomaly","",interval=(T+1,T+100*M))["status"]=="failed"
    first = center.run(cfg,"anomaly","",interval=(T,T+100*M))
    assert first["reviewed"]==100 and first["status"]=="candidate"
    v1 = first["version"]
    assert not center.status(cfg)["anomaly"]["active"]
    with pytest.raises(ValueError,match="approval"):
        center.control(cfg,"anomaly","deploy",v1)
    center.control(cfg,"anomaly","approve",v1)
    assert center.control(cfg,"anomaly","deploy",v1)["active"]==v1
    assert center.run(cfg,"anomaly",v1)["version"]==v1
    v2 = center.run(cfg,"anomaly","",interval=(T,T+120*M))["version"]
    center.control(cfg,"anomaly","approve",v2)
    center.control(cfg,"anomaly","deploy",v2)
    assert center.control(cfg,"anomaly","rollback")["active"]==v1
    anomaly.select(ledger,"disable")
    with pytest.raises(ValueError,match="matching"):
        center.control(cfg,"anomaly","rollback")
    with connect(ledger) as db:
        db.execute("UPDATE learning_minutes SET review='exclude' WHERE minute=?",(T,))
    with pytest.raises(ValueError):
        center.control(cfg,"anomaly","deploy",v1)
    assert not center.status(cfg)["anomaly"]["active"]


def test_session_release_rechecks_qualified_artifact(local,session_evidence,tmp_path):
    _,dataset,manifest = session_evidence
    cfg = load_settings()
    assert center.catalog(cfg)[0]["ready"]
    args = dict(cfg=cfg,model="session",dataset=dataset,manifest=manifest,outcomes=tmp_path)
    staged = center.run(**args)
    assert staged["status"]=="staged"
    with pytest.raises(ValueError):
        center.control(cfg,"session","approve",staged["version"])
    result = center.run(**args,candidate=staged["version"])
    assert result["evaluation"]["escalation"]["status"]=="qualified"
    version = result["version"]
    assert center.main(["deploy","session",version])==1
    assert center.main(["approve","session",version])==0
    assert center.main(["deploy","session",version])==0
    assert center.status(cfg)["session"]["version"]==version
    assert center.main(["rollback","session"])==0
    assert not model_registry.active_session()
    assert len(center.history(cfg))==2
    pin = model_registry._session_path(dataset,None).with_suffix(".pin")
    pin.write_text("wrong",encoding="ascii")
    assert center.main(["deploy","session",version])==1
    assert not model_registry.active_session()


def test_dashboard_explicit_training_and_no_rerun(local):
    from streamlit.testing.v1 import AppTest
    cfg = load_settings()
    app = AppTest.from_string("from netsentry import dashboard as d\nd.training_view(d.load_settings())",
                              default_timeout=45).run()
    assert not app.exception and not app.button and app.info
    register(cfg)
    app.run()
    assert not app.exception and not center.history(cfg)
    app.button[0].click().run()
    assert not app.exception and not app.error and len(app.table)==2
    assert app.get("download_button")
    app.run()
    assert len(center.history(cfg))==1
    assert not model_registry.active_session()
