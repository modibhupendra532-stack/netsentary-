"""Offline lifecycle and dashboard verification without writing native policies."""

import json
import sys
from dataclasses import replace

import pytest
import yaml

import run_netsentry
from netsentry import prevention as p, prevention_review as review
from netsentry.database import connect, initialize_database
from netsentry.risk import run_risk_scoring
from netsentry.settings import DEFAULT_CONFIG, PreventionSettings, SettingsError, load_settings
from netsentry.storage import ProcessEvent, store_host_events
from tests.test_detect import add, prevention_alert, save_risk_forecast

HARD = PreventionSettings("hard",True)
SOFT = PreventionSettings("soft",True)


@pytest.fixture
def ledger(tmp_path,monkeypatch):
    """Use an authentic local detector assessment and stop any unintended native call."""
    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    path = tmp_path/"primary.db"
    config["database"]["path"] = str(path)
    settings = tmp_path/"settings.yaml"
    settings.write_text(yaml.safe_dump(config),encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG",str(settings))
    monkeypatch.setattr(p,"enforce",lambda *a,**kw:pytest.fail("Unexpected native I/O"))
    initialize_database(path)
    stamp = prevention_alert(path)
    monkeypatch.setattr(p,"_now",lambda:stamp+1)
    return path


def approved(path):
    request, = p.plan(path,HARD)
    assert p.review(path,request,HARD,approve=True)=="approved"
    return request


def test_kill_switch_cancels_approval_survives_restart_and_never_replays(ledger):
    request = approved(ledger)
    result = p.emergency_stop(ledger,HARD)
    assert result["stopped"] and result["transitions"]=={request:"cancelled"}
    initialize_database(ledger)
    assert review.report(load_settings())["stopped"]
    assert not p.plan(ledger,SOFT)
    with pytest.raises(p.PreventionError):
        p.execute(ledger,request,HARD)
    p.release_stop(ledger)
    assert not p.plan(ledger,HARD)
    assert not review.report(load_settings())["stopped"]
    assert p.plan(ledger,SOFT)


def test_shutdown_during_install_and_outstanding_guard(ledger,monkeypatch):
    request = approved(ledger)
    calls = []
    def install(action,details,*,remove):
        calls.append(remove)
        if not remove:
            assert p.emergency_stop(ledger,HARD)["outstanding"] == [request]
            with pytest.raises(p.PreventionError):
                p.release_stop(ledger)
    monkeypatch.setattr(p,"enforce",install)
    assert p.execute(ledger,request,HARD)=="rolled_back"
    assert calls == [False,True]
    audit = review.report(load_settings())["audit"]
    assert audit["application"]["rate"]==0 and audit["rollback"]["rate"]==1
    assert not audit["inconsistent"]
    p.release_stop(ledger)


def test_failed_cleanup_remains_stopped_and_retry_is_idempotent(ledger,monkeypatch):
    request = approved(ledger)
    def native(action,details,*,remove):
        if remove:
            raise p.PreventionError("unknown state")
    monkeypatch.setattr(p,"enforce",native)
    p.execute(ledger,request,HARD)
    with pytest.raises(p.PreventionError):
        p.emergency_stop(ledger,HARD)
    report = review.report(load_settings())
    assert report["stopped"] and report["audit"]["rollback"]["rate"]==0
    with pytest.raises(p.PreventionError):
        p.release_stop(ledger)
    removed = []
    monkeypatch.setattr(p,"enforce",lambda a,d,*,remove:removed.append(remove))
    assert not p.emergency_stop(ledger,HARD)["outstanding"]
    assert not p.emergency_stop(ledger,HARD)["outstanding"]
    assert removed==[True]
    p.record_outcome(ledger,request,"false_block")
    with pytest.raises(p.PreventionError):
        p.record_outcome(ledger,request,"justified")
    audit = review.report(load_settings())["audit"]
    assert audit["rollback_failures"]==1 and audit["unreviewed"]==0
    for key in ("application","rollback","false_block"):
        assert audit[key]==dict(count=1,total=1,rate=1.)


@pytest.mark.parametrize("crash_at",["applying","reverting"])
def test_interrupted_intent_expires_to_removal_only(ledger,monkeypatch,crash_at):
    request = approved(ledger)
    operations = []
    def crash(action,details,*,remove):
        operations.append(remove)
        if remove == (crash_at=="reverting"):
            raise SystemExit
    monkeypatch.setattr(p,"enforce",crash)
    with pytest.raises(SystemExit):
        p.execute(ledger,request,HARD)
        p.rollback(ledger,request,HARD)
    assert p.audit(ledger,request)[-1]["status"]==crash_at
    now = p._now()
    monkeypatch.setattr(p,"_now",lambda:now+p.OPERATION_STALE_MS)
    monkeypatch.setattr(p,"enforce",lambda a,d,*,remove:operations.append(remove))
    assert p.reconcile(ledger,HARD)=={request:"rolled_back"}
    assert operations.count(False)==1 and operations[-1]
    assert not review.report(load_settings())["audit"]["inconsistent"]


def test_exact_lease_boundary_and_operator_outcome(ledger,monkeypatch):
    request = approved(ledger)
    operations = []
    monkeypatch.setattr(p,"enforce",lambda a,d,*,remove:operations.append(remove))
    p.execute(ledger,request,HARD)
    expires = p.audit(ledger,request)[0]["expires_at_ms"]
    monkeypatch.setattr(p,"_now",lambda:expires-1)
    assert p.check_applied(ledger,request,HARD)=="applied"
    monkeypatch.setattr(p,"_now",lambda:expires)
    assert p.check_applied(ledger,request,HARD)=="rolled_back"
    assert operations==[False,True]
    audit = review.report(load_settings())["audit"]
    assert audit["false_block"]["rate"] is None and audit["unreviewed"]==1
    p.record_outcome(ledger,request,"justified")
    assert review.report(load_settings())["audit"]["false_block"]["rate"]==0


@pytest.mark.parametrize("condition",["protected","dns","inbound","system","mapped"])
def test_critical_scope_cancels_earlier_approval(ledger,condition):
    request = approved(ledger)
    policy = HARD
    with connect(ledger) as db:
        if condition=="protected":
            policy = replace(HARD,protected_peers=["8.8.8.8"])
        elif condition=="dns":
            db.execute("UPDATE network_events SET dst_port=53")
        elif condition=="inbound":
            db.execute("UPDATE network_events SET direction='inbound'")
        elif condition=="mapped":
            db.execute("UPDATE network_events SET dst_ip='::ffff:8.8.8.8'")
        else:
            store_host_events(db,"test",[ProcessEvent(1000,22,11,process_name="SVCHOST.EXE")])
            db.execute("UPDATE correlated_events SET process_event_id=(SELECT MIN(id) FROM process_events)")
    assert p.execute(ledger,request,policy)=="cancelled"
    observation, = p.plan(ledger,policy)
    assert p.audit(ledger,observation)[0]["status"]=="observed"
    with pytest.raises(p.PreventionError):
        p.record_outcome(ledger,observation,"justified")


def test_hard_scope_rechecks_other_users_of_service(ledger):
    request = approved(ledger)
    with connect(ledger) as db:
        host = db.execute("SELECT host_id FROM network_events").fetchone()[0]
        add(db,p._now(),host=host,sport=42111)
        store_host_events(db,host,[ProcessEvent(p._now(),31,11,process_name="lsass.exe")])
        db.execute("""UPDATE correlated_events SET process_event_id=(SELECT MIN(id) FROM process_events)
                    WHERE id=(SELECT MAX(id) FROM correlated_events)""")
    assert p.execute(ledger,request,HARD)=="cancelled"
    request, = p.plan(ledger,HARD)
    assert p.audit(ledger,request)[0]["status"]=="observed"
    narrow, = p.plan(ledger,SOFT)
    assert p.audit(ledger,narrow)[0]["status"]=="pending"


def test_conflicting_allowlists_and_invalid_scopes():
    for peer in ("10.0.0.0/8","*","fe80::1%wifi",None):
        with pytest.raises(SettingsError):
            replace(SOFT,protected_peers=[peer])
    with pytest.raises(SettingsError):
        replace(SOFT,auto_approve_peers=["192.0.2.1"],protected_peers=["::ffff:192.0.2.1"])


def test_forecast_preview_approval_and_version_revocation(ledger):
    with connect(ledger) as db:
        fid = db.execute("SELECT feature_vector_id FROM alerts").fetchone()[0]
        key = save_risk_forecast(db,fid,probability=.95)
        db.execute("""UPDATE forecasts SET class_name='data_exfiltration',
            details_json=json_set(details_json,'$.signals',json_array('large_external_transfer',
            'outbound_asymmetry','above_host_baseline')) WHERE id=?""",(key,))
    run_risk_scoring(ledger)
    policy = replace(SOFT,require_approval=False,auto_approve_peers=["8.8.8.8"])
    cfg = replace(load_settings(),prevention=policy)
    assert review.report(cfg)["soft_preview"]["forecast_supported"]==1
    request, = p.plan(ledger,policy)
    assert p.audit(ledger,request)[-1]["status"]=="approved"
    with connect(ledger) as db:
        db.execute("UPDATE forecasts SET model_version='retired'")
    assert p.execute(ledger,request,policy)=="cancelled"
    next_id, = p.plan(ledger,policy)
    assert p.audit(ledger,next_id)[-1]["status"]=="pending"
    assert review.report(cfg)["soft_preview"]["forecast_supported"]==0
    with connect(ledger) as db:
        db.execute("""UPDATE forecasts SET model_version=?,
            details_json=json_remove(details_json,'$.signals[2]')""",(p.MODEL_VERSION,))
    assert review.report(cfg)["soft_preview"]["forecast_supported"]==0


def test_audit_fork_and_scope_changes_fail_closed(ledger):
    request = approved(ledger)
    with connect(ledger) as db:
        db.execute("UPDATE actions SET target='wrong scope' WHERE status='approved'")
    assert p.execute(ledger,request,HARD)=="cancelled"
    with connect(ledger) as db:
        p._append(db,p._history(db,request)[0],"approved","operator","duplicate")
    result = review.report(load_settings())
    assert result["status"]=="audit_error" and result["audit"]["inconsistent"]==[request]
    assert result["audit"]["application"]["rate"] is None


def test_advice_handles_stale_and_forecast_only():
    row = dict(scope="incident",subject=4,score=30,severity="low",components=dict(chain=0,forecast=2))
    risk = dict(status="ok",rows=[row])
    assert "corroborate" in review._advice(risk,False)[0]["recommendation"]
    row["score"] = 85
    row["components"]["chain"] = 12
    assert "linked" in review._advice(risk,False)[0]["recommendation"]
    risk["status"] = "stale"
    assert "Restore" in review._advice(risk,False)[0]["recommendation"]
    assert "stopped" in review._advice(risk,True)[0]["recommendation"]


def test_pending_dashboard_is_read_only(ledger,monkeypatch):
    """Even a current request needs a separate local operator decision."""
    from streamlit.testing.v1 import AppTest
    from netsentry import learning
    request, = p.plan(ledger,HARD)
    monkeypatch.setattr(learning,"now_ms",p._now)
    app = AppTest.from_string(
        "from netsentry import dashboard as d\nfrom dataclasses import replace\n"
        "s=d.load_settings()\nd.actions(replace(s,prevention=replace(s.prevention, mode='hard')))",
        default_timeout=35).run()
    assert not app.exception and not app.button
    assert any(f"approve --request-id {request}" in item.value for item in app.code)
    with connect(ledger,read_only=True) as db:
        assert [row["status"] for row in p._history(db,request)] == ["pending"]


def test_cli_and_dashboard(ledger,monkeypatch,capsys):
    from streamlit.testing.v1 import AppTest
    def run(command):
        monkeypatch.setattr(sys,"argv",["run_netsentry.py","--prevention",command])
        assert run_netsentry.main()==0
        return capsys.readouterr().out
    assert json.loads(run("report"))["audit"]["application"]["rate"] is None
    assert json.loads(run("emergency-stop"))["stopped"]
    app = AppTest.from_string("from netsentry import dashboard as d\nd.actions(d.load_settings())",
                              default_timeout=35).run()
    assert not app.exception and app.warning and len(app.metric)==3
    run("release-stop")
    assert not json.loads(run("report"))["stopped"]
    assert run_netsentry._parse_args(["--risk","--prevention","decide"]).risk
    with pytest.raises(SystemExit):
        run_netsentry._parse_args(["--risk","--prevention","emergency-stop"])
