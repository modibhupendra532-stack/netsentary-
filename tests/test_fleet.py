"""Isolated fleet, privacy, scale, model, UI and API regression tests."""

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from tests.test_api import path, dashboard_config, anyio_backend, client
from netsentry import (anomaly, explain, fleet, fleet_analysis, fleet_intel as intel,
                       fleet_portable, fleet_runtime, integrity, learning)
from netsentry.database import connect
from netsentry.settings import load_settings
from scripts import fleet as cli

M = learning.MINUTE
NOW = 1800000000000


@pytest.fixture(autouse=True)
def isolated(monkeypatch, dashboard_config):
    monkeypatch.setattr(integrity,"STORE",dashboard_config.parent/"receipts.db")
    monkeypatch.setattr(learning,"now_ms",lambda: NOW)
    return load_settings()


def row(age=1, **kw):
    return dict(dict(minute=NOW-age*M,session=1,packets=2,sent=10,received=20,flows=1,
                     stages=[],coverage="not_configured",hits=[]),**kw)


def bundle(node, *rows):
    return fleet.envelope(node*32,"learning",NOW,list(rows) or [row()])


def test_enrollment_rollback_overlap_and_health(path):
    assert fleet_analysis.report(path)["status"]=="not_started"
    a = bundle("a")
    with pytest.raises(ValueError):
        fleet.ingest(path,a)
    assert fleet.ingest(path,a,enroll=True)["added"]==1
    assert fleet.ingest(path,a)["unchanged"]==1
    with pytest.raises(ValueError):
        fleet.ingest(path,bundle("a",row(2),row(sent=0)))
    assert fleet_analysis.report(path)["nodes"][0]["minutes"]==1
    assert fleet.ingest(path,bundle("a",row(stages=["discovery"])))["updated"]==1
    with pytest.raises(ValueError):
        fleet.ingest(path,dict(a,node=fleet.initialize(path)),enroll=True)
    with pytest.raises(ValueError):
        fleet.manage(path,fleet.initialize(path),False)
    fleet.manage(path,a["node"],False)
    with pytest.raises(ValueError):
        fleet.ingest(path,a,enroll=True)
    assert fleet_analysis.report(path)["nodes"][0]["state"]=="suspended"
    fleet.manage(path,a["node"],True)
    assert fleet_analysis.report(path)["status"]=="single_endpoint"
    fleet.ingest(path,bundle("b",row(10)),enroll=True)
    assert fleet_analysis.report(path)["nodes"][1]["state"]=="stale"


@pytest.mark.parametrize("field,value",[
    ("minute",NOW),("minute",NOW-M+1),("minute",NOW-30*intel.DAY),("packets",True),
    ("flows",3),("received",-1),("session",0),("stages",["private"]),("raw","text"),
    ("hits",[["f"*64,False]]),("coverage",[]),("coverage","counters_only")])
def test_reject_unsafe_minutes(field,value):
    with pytest.raises(ValueError):
        bundle("a",row(**{field:value}))


def test_temporal_correlation_gap_and_identity(path):
    evidence = dict(coverage="checked",hits=[["c"*64,True]],stages=["transfer"])
    for key in "abc":
        history = [row(i) for i in range(31,1,-1)]
        if key=="c":
            history[5]["session"] = 2
        last = row(sent=2000000,**evidence)
        if key=="b":
            last["hits"] = [["c"*64,False]]
        if key=="c":
            last["hits"] = [["b"*64,True]]
        fleet.ingest(path,bundle(key,*history,last),enroll=True)
    r = fleet_analysis.report(path,1)
    assert r["comparable_minutes"]==1 and r["coordinated_uploads"][0]["nodes"]==["a"*32,"b"*32]
    assert len(r["shared_contacts"])==1 and r["shared_contacts"][0]["linked_nodes"]==["a"*32]
    assert r["shared_contacts"][0]["coincident_stages"]==["transfer"]
    fleet.manage(path,"b"*32,False)
    fleet.ingest(path,bundle("d",row(17,**evidence)),enroll=True)
    r = fleet_analysis.report(path)
    assert not r["shared_contacts"] and not r["coordinated_uploads"]
    fleet.ingest(path,bundle("d",row(16,**evidence)))
    assert len(fleet_analysis.report(path,1)["shared_contacts"])==1


def source(cfg):
    dbpath = learning.location(cfg)
    learning.initialize(dbpath)
    with connect(dbpath) as db:
        db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,flows,packets)
                   VALUES(?,1,60000,1,1,2),(?,1,59999,1,0,0)""",(NOW-M,NOW-2*M))
        db.execute("""INSERT INTO network_events(host_id,interface,first_seen_ms,last_seen_ms,src_ip,
            dst_ip,protocol,direction,packet_count,byte_count,dns_query)
            VALUES('private-host','private-adapter',?,?,'192.0.2.1','192.0.2.2','UDP',
                   'outbound',2,20,'Check.test.')""",(NOW-M,NOW-M))
        db.execute("""INSERT INTO learning_alerts(variant,detector,scope,start_ms,last_ms,confidence,basis)
                    VALUES('current','port_scan','private',?,?,'low','private')""",(NOW-M,NOW-M))
        db.execute("INSERT INTO learning_alert_flows VALUES(1,1)")
    return dbpath


def test_feed_receipt_coverage_and_export(isolated,path):
    database = source(isolated)
    feed = dict(version=1,start=NOW-3*M,end=NOW+M,indicators=[dict(kind="domain",value="check.test")])
    f = path.parent/"feed.json"
    f.write_bytes(fleet.encoded(feed))
    digest = intel.digest(f.read_bytes())
    with pytest.raises(ValueError):
        intel.install(path,f,"0"*64)
    assert intel.install(path,f,digest)["indicators"]==1
    with pytest.raises(ValueError):
        intel.install(path,f,digest)
    out = path.parent/"export.json"
    receipt = fleet.export(isolated,out,60)
    assert receipt["minutes"]==1
    doc = intel.checked_json(out,receipt["sha256"])
    assert doc["minutes"][0]["hits"]==[[intel._key("domain","check.test"),True]]
    assert all(s not in out.read_text().lower() for s in ("private","192.0","check.test"))
    with pytest.raises(FileExistsError):
        fleet.export(isolated,out,60)
    with connect(database,read_only=True) as db:
        active = intel.load(path)
        assert intel.matches(db,NOW-M,2,active,NOW)==("incomplete",[])
        assert intel.matches(db,NOW-M,1,active,NOW+M)==("expired",[])
        assert intel.matches(db,NOW-5*M,1,active,NOW)==("outside_validity",[])
    intel._location(path).write_bytes(b"{}")
    with pytest.raises(ValueError):
        fleet.snapshot(isolated)


def test_untrusted_json_and_indicators(path):
    f = path.parent/"bad.json"
    f.write_bytes(b'{"value":0,"value":1}')
    with pytest.raises(ValueError):
        intel.checked_json(f,intel.digest(f.read_bytes()))
    for kind,value in (("ip","127.0.0.1"),("domain","a.test/path"),("ip","224.0.0.1")):
        with pytest.raises(ValueError):
            intel._key(kind,value)


@pytest.mark.parametrize("system",["Linux","Darwin","Windows"])
def test_counter_only(system, monkeypatch, path):
    monkeypatch.setattr(fleet.platform,"system",lambda:system)
    t = [NOW//1000-60]
    def advance(seconds):
        t[0] += seconds
    def read(**kwargs):
        assert kwargs==dict(pernic=True,nowrap=False)
        return {"test":SimpleNamespace(bytes_sent=t[0],bytes_recv=t[0]*2,
                packets_sent=t[0],packets_recv=t[0],errin=0,errout=0,dropin=0,dropout=0)}
    clock = lambda:t[0]
    rows = fleet_portable.sample("test",1,read,clock,advance,clock)
    assert rows[0]["packets"]==120 and rows[0]["sent"]==60
    doc = fleet.envelope("a"*32,"counters",NOW,rows)
    fleet.ingest(path,doc,enroll=True)
    assert fleet_analysis.report(path)["nodes"][0]["system"]==system
    altered = deepcopy(doc)
    altered["minutes"][0]["flows"] = 0
    with pytest.raises(ValueError):
        fleet.validate(altered,NOW)
    with pytest.raises(ValueError):
        fleet_portable.sample("test",1,read,clock,lambda n: advance(n+5),clock)


def test_model_additivity():
    samples = [(n,n*3,900,n*5,n%4) for n in range(60)]
    model = anomaly._fit(samples[:32],samples[32:48],samples[48:])
    result = explain.contributions(model,samples[-1])
    expected = anomaly._score(model,anomaly._values(samples[-1]))
    assert result["score"]==expected
    assert result["baseline"]+sum(v["contribution"] for v in result["features"])==pytest.approx(expected)
    assert next(v for v in result["features"] if v["value"]==900)["contribution"]==0


def test_watch_rechecks_stale_supervisor_before_sync(isolated,path,monkeypatch):
    """Renew the watcher after a delayed poll and exit on an explicit stop."""
    source(isolated)
    states = iter(("stale","running","stopped"))
    monkeypatch.setattr(fleet_runtime.supervisor,"status",
                        lambda p:dict(state=next(states),detail=dict(learning="running")))
    delays = []
    monkeypatch.setattr(fleet_runtime.time,"sleep",delays.append)
    assert fleet_runtime.watch(isolated)["worker"]=="stopped"
    assert delays==[fleet_runtime.supervisor.POLL,30]
    assert fleet_analysis.report(path)["nodes"][0]["minutes"]==1


def test_watch_scale_and_cli(isolated,path,monkeypatch,capsys):
    source(isolated)
    monkeypatch.setattr(fleet_runtime.supervisor,"status",
                        lambda p:dict(state="running",detail=dict(learning="running")))
    monkeypatch.setattr(fleet_runtime.time,"sleep",lambda seconds:fleet_runtime.stop(path))
    assert cli.main(["watch"])==0
    assert fleet_analysis.report(path)["worker"]=="stopped"
    assert cli.main(["sync"])==0
    assert cli.main(["report"])==0
    capsys.readouterr()
    assert cli.main(["evaluate","--devices","3"])==0
    assert json.loads(capsys.readouterr().out)["rows"]==3
    assert len(fleet_analysis.report(path)["nodes"])==1
    assert cli.main(["evaluate","--devices","101"])==1


@pytest.mark.anyio
async def test_granted_views(client,path):
    for route in ("/api/fleet","/api/explanations/network"):
        assert (await client.get(route,headers={"authorization":""})).status_code==401
        assert (await client.get(route)).json()["status"]=="not_started"
    assert (await client.get("/api/fleet?minutes=181")).status_code==422
    assert (await client.get("/api/explanations/network?minute=5")).status_code==422
    fleet.ingest(path,bundle("b"),enroll=True)
    assert (await client.get("/api/fleet")).json()["status"]=="single_endpoint"


def test_fleet_view(path):
    from streamlit.testing.v1 import AppTest
    fleet.ingest(path,bundle("a"),enroll=True)
    app = AppTest.from_string("from netsentry import dashboard as d\nd.fleet_view(d.load_settings())",
                              default_timeout=20).run()
    assert not app.exception and not app.error
    assert app.dataframe[0].value["Minutes"].tolist()==[1]
