"""Isolated verification with synthetic minutes and no system capture."""

import csv
import json
from types import SimpleNamespace

import pytest

from tests.test_api import path, dashboard_config
from scripts import soak_report as soak
from netsentry import learning
from netsentry.database import connect
from netsentry.health import write_heartbeat
from netsentry.settings import load_settings

M = learning.MINUTE
T = 20_000*soak.DAY - 2*M


@pytest.fixture
def cfg(dashboard_config,monkeypatch):
    """Keep every sample and SQL statement inside the isolated fixture."""
    settings = load_settings()
    monkeypatch.setattr(soak,"ROOT",dashboard_config.parent)
    monkeypatch.setattr(soak,"FOLDER",dashboard_config.parent/".soak")
    monkeypatch.setattr(learning,"now_ms",lambda:T+10*M)
    learning.initialize(learning.location(settings))
    with connect(learning.location(settings)) as db:
        db.executemany("""INSERT INTO learning_minutes(minute,session,analyzed,observed_ms,issue)
                    VALUES(?,1,?,?,?)""",[(T+i*M,int(i!=4),59000 if i==6 else M,
                                           "capture_loss" if i==3 else None) for i in [1,2,3,4,5,6]])
    return settings


def test_edges_unmeasured_and_read_only(cfg,capsys):
    file = learning.location(cfg)
    before = file.read_bytes()
    assert soak.main(["report","--start",soak.stamp(T),"--end",soak.stamp(T+8*M)])==0
    r = json.loads(capsys.readouterr().out)
    assert r["ledger"]["gap_minutes"]==5 and r["ledger"]["gap_count"]==3
    assert r["ledger"]["healthy_hours"]==.05
    assert r["ledger"]["longest_healthy_hours"]==round(2/60,6)
    assert [g["minutes"] for g in r["ledger"]["gaps"]]==[1,2,2]
    assert r["core"] is None and r["driver_drops"]["observed"] is None
    assert r["queue_drops"]["unknown_minutes"]==8
    assert r["resources"]=={} and not soak.FOLDER.exists()
    assert file.read_bytes()==before


def test_sample_range_reset_missing_and_growth(cfg,monkeypatch):
    """Simulate a suspension across a minute boundary and a new session."""
    clock = [T]
    monkeypatch.setattr(learning,"now_ms",lambda:clock[0])
    def advance(seconds):
        clock[0] += 2*M if clock[0]==T+2*M else int(seconds*1000)
    monkeypatch.setattr(soak.time,"sleep",advance)
    def observation(settings):
        i = (clock[0]-T)//M
        session = 2 if i>=5 else 1
        return (i*60,1,(session,10+i,0 if i==2 else i),100+i,200-i,
                {(96127,1.0):("network",3*i,1000+i),(96128,i):("network",3*i,50)})
    monkeypatch.setattr(soak,"snapshot",observation)
    assert soak.main(["sample","--minutes","5"])==0
    file = next(soak.FOLDER.glob("*.csv"))
    text = file.read_text()
    assert "96127" not in text and "96128" not in text
    rows = list(csv.DictReader(text.splitlines()))
    assert [r["cpu_pct"] for r in rows if r["role"]=="network"]==[
           "","","5.0","","5.0","","","", "5.0",""]
    r = soak.report(cfg,T,T+5*M)
    assert r["samples"]==5 and r["expected_samples"]==6
    assert r["core"]["gap_minutes"]==4
    assert r["driver_drops"]==dict(observed=2,known_minutes=2,unknown_minutes=3)
    assert r["queue_drops"]==dict(observed=1,known_minutes=1,unknown_minutes=4)
    assert r["resources"]["network"]["peak_rss_bytes"]==1005
    assert [day["primary_bytes"] for day in r["growth"]]==[2,3]
    assert [day["ledger_bytes"] for day in r["growth"]]==[-2,-3]
    assert soak.report(cfg,T+M,T+2*M)["driver_drops"]["observed"]==1


def test_heartbeat_counters_and_quiet_sample(cfg,monkeypatch):
    file = learning.location(cfg)
    with connect(file) as db:
        session = learning.begin(db,T,"fixture",123,1.0,"test")
        write_heartbeat(db,"capture:fixture",ts=T,detail=json.dumps(
            dict(driver_drops=None,queue_drops=4,ignored="sensitive")))
    assert soak._counters(file,T)==(session,None,4)
    assert soak._counters(file,T+15001)==(None,None,None)
    monkeypatch.setattr(soak,"_resources",lambda:{})
    assert soak.snapshot(cfg)[1]==0
    assert soak._size(file)>=file.stat().st_size


def test_resource_scope(cfg,monkeypatch):
    def task(pid,command):
        return SimpleNamespace(pid=pid,cwd=lambda:str(soak.ROOT),cmdline=lambda:command,
            create_time=lambda:2.,cpu_times=lambda:SimpleNamespace(user=1,system=2),
            memory_info=lambda:SimpleNamespace(rss=90))
    proc = task(0,["runtime","scripts/learn.py","worker"])
    foreign = task(1,["runtime","../scripts/learn.py"])
    monkeypatch.setattr(soak.psutil,"process_iter",lambda:[proc,foreign])
    assert list(soak._resources().values())==[("network",3,90)]


def test_invalid_bounds_and_missing_database(cfg,monkeypatch,capsys):
    for value in ("2026-01-01T00:00","2026-01-01T00:00:01Z"):
        with pytest.raises(ValueError):
            soak.minute(value)
    assert soak.minute("2026-01-01T05:30+05:30")==soak.minute("2026-01-01T00:00Z")
    for start,end in [(T,T),(T+M,T),(T,T+11*M),(T-32*soak.DAY,T)]:
        with pytest.raises(ValueError):
            soak.report(cfg,start,end)
    with pytest.raises(ValueError):
        soak.sample(cfg,0)
    missing = soak.ROOT/"absent.db"
    monkeypatch.setattr(learning,"location",lambda c:missing)
    assert soak.main(["report","--start",soak.stamp(T),"--end",soak.stamp(T+M)])==1
    assert not missing.exists() and not capsys.readouterr().out
