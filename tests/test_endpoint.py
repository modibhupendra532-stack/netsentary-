"""Offline Windows metadata fixtures against the production registry, poller and dashboard."""

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from netsentry import endpoint as ep, endpoint_poll as poll
from netsentry.database import connect, initialize_database
from netsentry.settings import DEFAULT_CONFIG, EndpointSettings, SettingsError
from netsentry.windows_events import CHANNELS, Entry, Page, Reader, _Value, error_status
from scripts import endpoint as cli

T = 1800000000000


@pytest.fixture
def path(tmp_path):
    """Never access the live endpoint database."""
    file = tmp_path/"endpoint"/"events.db"
    ep.initialize(file)
    return file


def test_native_field_width_and_checkpoint(monkeypatch):
    """Windows fills only the low bytes of numeric variants. Respect forward and reverse cursors."""
    assert _Value(0xAA0000000000+7045,0,6).read()==7045
    assert _Value(0xBB0000000000+22,0,8).read()==22
    assert _Value(116444736000000000+T*10000,0,17).read()==T
    assert _Value(0,0,0).read() is None
    reader = object.__new__(Reader)
    queries = []
    def query(source,expression,limit,latest=False):
        queries.append(expression)
        if latest:
            return [Entry(8,T,7040)]
        return [Entry(i,T+i,7045) for i in (5,6,8)][:limit]
    monkeypatch.setattr(reader,"_read",query)
    page = reader.page("system",0,limit=2)
    assert page.cursor == 6 and page.backlog and len(page.entries)==2
    assert "timediff" in queries[-1]
    assert reader.page("system",8).entries==[]
    assert reader.page("system",99).reset
    assert reader.page("system",4).cursor==8 and "EventRecordID>4" in queries[-1]
    with pytest.raises(ValueError):
        reader.page("system",-1)


def test_authentication_and_privilege_links(path):
    """Track peer failure bursts without inferring an account compromise from a peer match."""
    fields = {"TargetUserName":"private-account", "TargetDomainName":"private-domain",
              "LogonType":"3", "IpAddress":"192.0.2.5", "TargetLogonId":"0xabc"}
    entries = [Entry(i,T+100*i,4625,fields) for i in range(1,7)]
    entries.extend([Entry(7,T+700,4624,fields),
                    Entry(8,T+800,4672,{"SubjectLogonId":"0xabc"}),
                    Entry(9,T+900,4634,fields),
                    Entry(10,T+1000,4673,{"SubjectLogonId":"0xabc"}),
                    Entry(11,T+1100,4732,{"TargetSid":"S-1-5-32-544"})])
    with connect(path) as db:
        page = Page(entries,11)
        assert ep.commit_page(db,"security",page,T)==11
        assert ep.commit_page(db,"security",page,T)==0
        assert db.execute("SELECT COUNT(DISTINCT account) FROM endpoint_events").fetchone()[0]==1
        assert db.execute("SELECT related_id FROM endpoint_events WHERE record=8").fetchone()[0]==7
        assert db.execute("SELECT related_id FROM endpoint_events WHERE record=10").fetchone()[0] is None
        assert [r[0] for r in db.execute("SELECT signal FROM endpoint_events WHERE signal IS NOT NULL ORDER BY id")]==[
            "repeated_failures","peer_success_after_failures","admin_group_change"]
        stored = "\n".join(db.iterdump()) + json.dumps(ep.report(path))
        assert all(v not in stored for v in ("private-account","private-domain","192.0.2.5","0xabc"))
    assert ep.report(path)["failures"]==6


def test_missing_peer_and_expired_attempts(path):
    """Unknown, loopback, disjoint peers and old records cannot combine into a burst."""
    peers = ["-","127.0.0.1","192.0.2.1","192.0.2.2"]*4
    records = [Entry(i+1,T+i*310000,4625,{"IpAddress":p}) for i,p in enumerate(peers)]
    with connect(path) as db:
        ep.commit_page(db,"security",Page(records,16),T)
    assert ep.report(path)["signals"]==0


def test_sensitive_resources_and_sysmon_redaction(path):
    """Names, contents, registry data and command lines never cross the allowlist."""
    sensitive = r"C:\Users\private-account\Documents\private-object.txt"
    payload = {"ObjectType":"File","ObjectName":sensitive,"AccessMask":"0x2","CommandLine":"secret-argument"}
    records = [Entry(1,T,4663,payload),Entry(2,T+1,4663,dict(payload,ObjectName=r"C:\Other\test")),
               Entry(3,T+2,4657,{"ObjectName":r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                                 "NewValue":"untrusted-value"})]
    sysmon = [Entry(1,T,1,{"Image":r"C:\Windows\System32\cmd.exe","ParentImage":r"C:\Office\WINWORD.EXE"}),
              Entry(2,T+1,11,{"TargetFilename":sensitive}),
              Entry(3,T+2,13,{"TargetObject":r"HKLM\System\CurrentControlSet\Services\private-service"}),
              Entry(4,T+3,3,{"DestinationIp":"192.0.2.101"})]
    with connect(path) as db:
        assert ep.commit_page(db,"security",Page(records,3),T)==2
        assert ep.commit_page(db,"sysmon",Page(sysmon,4),T)==4
        text = "\n".join(db.iterdump())
        for value in ["private-account","private-object","untrusted-value","secret-argument",
                      "private-service","192.0.2.101","WINWORD.EXE"]:
            assert value not in text
        assert all(v in text for v in ["office_child_interpreter","sensitive_write","logon_keys","service_keys"])
    assert ep.process_signal(r"C:\Users\user\Downloads\tool.exe","explorer.exe")=="unusual_image_location"


def test_session_reuse_and_service_events(path):
    """Different users sharing a desktop ID must not be linked to one another."""
    records = [Entry(1,T,21,{"SessionID":1,"User":"example-a"}),
               Entry(2,T+1,24,{"SessionID":1,"User":"example-b"}),
               Entry(3,T+2,23,{"SessionID":1,"User":"example-a"})]
    with connect(path) as db:
        ep.commit_page(db,"session",Page(records,3),T)
        ep.commit_page(db,"system",Page([Entry(1,T,7045)],1),T)
    result = ep.report(path)
    assert result["events"]==4 and result["linked"]==1 and result["signals"]==0
    assert "example-" not in json.dumps(result)


def test_markers_and_atomic_failure(path):
    """First sight and permission failures do not fabricate changes. Roll back a bad batch."""
    with connect(path) as db:
        ep.markers(db,{"hosts_file":(1,2),"user_run":(3,4)},T)
        ep.markers(db,{"hosts_file":(1,2),"user_run":None},T+1)
        ep.markers(db,{"hosts_file":(1,3),"user_run":(3,5)},T+2)
        assert ep.report(path)["signals"]==2
        with pytest.raises(ValueError):
            ep.markers(db,{"hosts_file":(2,3),"private-path":(99,)},T+3)
        assert ep.report(path)["signals"]==2
        with pytest.raises(OverflowError):
            ep.commit_page(db,"system",Page([Entry(1,T,7040),Entry(2,2**65,7045)],2),T)
        assert not db.execute("SELECT 1 FROM endpoint_health WHERE source='system'").fetchone()
    assert ep.report(path)["events"]==2


def test_degraded_polling_and_retention(path,monkeypatch):
    """One unavailable channel must not interrupt other evidence, or erase its cursor."""
    cfg = EndpointSettings(sysmon=False)
    calls=[]
    def read(source,cursor,lookback_hours=24):
        calls.append(source)
        if source=="security":
            raise PermissionError(5,"denied")
        return Page([Entry(1,T,7040)] if source=="system" else [],2)
    reader = SimpleNamespace(page=read)
    monkeypatch.setattr(poll,"watch",lambda p: {"project_settings":(1,2)})
    monkeypatch.setattr(poll,"now_ms",lambda: T)
    monkeypatch.setattr(poll.psutil,"pids",lambda: [])
    with connect(path) as db:
        ep.commit_page(db,"security",Page([Entry(1,T-31*ep.DAY,4625)],99),T)
        poll.sweep(db,reader,cfg,DEFAULT_CONFIG,None)
        assert db.execute("SELECT cursor FROM endpoint_health WHERE source='security'").fetchone()[0]==99
        poll._claim(db,cfg)
        with pytest.raises(RuntimeError,match="already running"):
            poll._claim(db,cfg)
    result = ep.report(path)
    assert "sysmon" not in calls and result["events"]==1
    assert poll.security_check(reader)=={"security":"access_denied"}
    assert error_status(OSError(15007,"absent"))=="not_installed"


def test_process_polling_and_privacy(path,monkeypatch):
    """Record new lifetimes, ignoring command lines and excluding the initial inventory."""
    proc = SimpleNamespace(create_time=lambda:T/1000,exe=lambda:r"C:\Temp\private-app.exe",
        parent=lambda:None,username=lambda:"private-user",is_running=lambda:True)
    monkeypatch.setattr(poll.psutil,"pids",lambda:[22])
    monkeypatch.setattr(poll.psutil,"Process",lambda pid:proc)
    monkeypatch.setattr(poll,"_desktop",lambda pid:1)
    with connect(path) as db:
        observed=poll.processes(db,None,T)
        assert not db.execute("SELECT 1 FROM endpoint_events").fetchone()
        poll.processes(db,observed,T+100)
        poll.processes(db,{(22,T-100)},T+200)
        assert db.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0]==1
        assert "private-" not in "\n".join(db.iterdump())


def test_settings_and_cli(path,monkeypatch,capsys):
    """Keep configuration optional and the manual check independent of all database writes."""
    cfg = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    cfg.pop("endpoint")
    cfg["database"]["path"]=str(path.parent.parent/"primary.db")
    config = path.parent.parent/"test.yaml"
    config.write_text(yaml.safe_dump(cfg))
    args=["--config",str(config)]
    assert cli.main(["status",*args])==0
    assert json.loads(capsys.readouterr().out)["status"]=="idle"
    assert cli.main(["stop",*args])==0
    capsys.readouterr()
    monkeypatch.setattr(cli,"Reader",lambda:SimpleNamespace(page=lambda *args:Page([Entry(2,T,4625)],2)))
    assert cli.main(["security-check",*args])==0
    assert json.loads(capsys.readouterr().out)["event_ids"]=={"4625":1}
    assert not (path.parent.parent/"primary.db").exists()
    with pytest.raises(SettingsError):
        EndpointSettings(poll_seconds=1)
    other=path.parent/"other.db"
    initialize_database(other)
    with pytest.raises(ValueError):
        ep.initialize(other)


def test_endpoint_dashboard(path):
    """Surface degraded coverage next to the real persisted evidence."""
    from streamlit.testing.v1 import AppTest
    with connect(path) as db:
        ep.commit_page(db,"defender",Page([Entry(1,T,1116)],1),T)
        ep.health(db,"security","access_denied",T)
    app = AppTest.from_string(
        "from types import SimpleNamespace as NS\nfrom pathlib import Path\n"
        "from netsentry import dashboard\n"
        f"dashboard.endpoint_view(NS(database=NS(path=Path({str(path.parent.parent/'primary.db')!r}))))",
        default_timeout=30).run()
    assert not app.exception and app.warning and app.metric[0].value=="1"
    assert app.dataframe[0].value["Activity"].tolist()==["threat_detected"]
