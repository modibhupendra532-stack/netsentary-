"""Exercise the twelve passive indicators without network transmission or native policy writes."""

import json

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from netsentry import access, api, endpoint, indicator_rules as rules, indicators, learning, link_state
from netsentry.database import connect
from netsentry.settings import load_settings
from netsentry.windows_events import Entry, Page
from scripts import indicators as cli
from tests.test_api import path, dashboard_config, anyio_backend

M = learning.MINUTE
T = 1800000000000


def row(**updates):
    return dict(last_seen_ms=T+11, src_ip="192.0.2.1", dst_ip="192.0.2.2", src_port=40000,
                dst_port=443, protocol="TCP", direction="inbound", packet_count=600, byte_count=300,
                tcp_flags=2, syn_count=600, reply_count=0) | updates


def categories(items):
    return {f.category for f in items}


def test_service_and_distributed_pressure_are_distinct():
    minutes = [(T, 1)]
    def score(*events):
        return categories(rules.network(minutes, events))
    assert score(row()) == {"dos"}
    assert not score(row(tcp_flags=18), row(reply_count=600), row(direction="outbound"))
    assert score(row(protocol="UDP", packet_count=6000)) == {"dos"}
    assert not score(row(protocol="UDP", packet_count=6000, src_port=53))
    peers = [row(src_ip=f"192.0.2.{i+10}", syn_count=30) for i in range(20)]
    assert score(*peers) == {"ddos"}
    assert not score(*[r | dict(dst_port=8000+i) for i,r in enumerate(peers)])
    assert not score(*peers[:-1])


def test_udp_resolver_competition_needs_request_and_expected_response():
    q = row(direction="outbound", dst_port=53, protocol="UDP")
    a = row(src_ip=q["dst_ip"], dst_ip=q["src_ip"], src_port=53, dst_port=40000, protocol="UDP")
    rogue = a | dict(src_ip="192.0.2.20")
    for traffic in ([q,a], [a,rogue], [q,rogue], [q,a,rogue,q | dict(dst_ip=rogue["src_ip"])]):
        assert not rules.network([(T,1)],traffic)
    assert categories(rules.network([(T,1)], [q,a,rogue])) == {"dns_spoofing"}
    rogue["dst_port"] += 1
    assert not rules.network([(T,1)], [q,a,rogue])


def test_regular_secure_service_restart_and_gaps():
    minutes = [(T+i*M, 1) for i in range(6)]
    traffic = [row(direction="outbound", dst_ip="1.1.1.1", last_seen_ms=m+1, syn_count=1) for m,_ in minutes]
    assert categories(rules.network(minutes, traffic)) == {"encrypted_pattern"}
    assert not rules.network(minutes[:-1]+[(T+5*M,2)], traffic)
    assert not rules.network(minutes[:2]+minutes[3:], traffic)
    assert not rules.network(minutes, [r | dict(dst_ip="10.0.0.1") for r in traffic])
    traffic[-1]["byte_count"] = 30000
    assert not rules.network(minutes, traffic)


def event(**updates):
    return dict(source="security", at_ms=T, category="failed_logon", actor="process", peer="peer",
                account="account", code=4625, logon_type=3, signal=None, resource=None) | updates


def test_host_identity_and_time_constraints():
    events = [event(account=str(i%5), at_ms=T+i) for i in range(10)]
    assert categories(rules.host(events)) == {"credential_stuffing"}
    for change in (dict(account=None), dict(account="one"), dict(logon_type=2), dict(peer=None)):
        assert not rules.host([e | change for e in events])
    assert not rules.host(events[:9]+[event(at_ms=T+5*M)])
    with pytest.raises(ValueError):
        rules.host(reversed(events))
    reads = [event(category="resource_access",resource="user_files",code=4663)]*30
    connection = event(source="sysmon", category="network_connect", code=3)
    assert categories(rules.host(reads+[connection])) == {"insider"}
    for change in (dict(account="other"), dict(peer=None), dict(at_ms=T+5*M)):
        assert not rules.host(reads+[connection | change])


def test_file_burst_requires_both_actions_with_same_process_lifetime():
    created = event(source="sysmon", code=11, category="file_create", resource="user_files")
    removed = created | dict(code=26, category="file_delete")
    assert categories(rules.host([created]*10+[removed]*10)) == {"ransomware"}
    assert not rules.host([created]*30)
    assert not rules.host([created]*10+[removed | dict(actor="other")]*10)
    start = created | dict(code=1, category="process_start")
    assert not rules.host([created]*10+[start]+[removed]*10)
    assert not rules.host([created]*10+[removed | dict(at_ms=T+M)]*10)


def test_windows_metadata_adapters_and_health(dashboard_config, monkeypatch):
    cfg = load_settings()
    file = endpoint.location(cfg)
    endpoint.initialize(file)
    monkeypatch.setattr(learning, "now_ms", lambda:T+100)
    with connect(file) as db:
        db.execute("UPDATE endpoint_control SET wanted=1,last_ms=?,status='running'", (T,))
        db.commit()
        endpoint.commit_page(db, "security", Page([
            Entry(1,T,4732,{"TargetSid":"S-1-5-32-544"}), Entry(2,T,4698)],2), T)
        endpoint.commit_page(db,"defender",Page([Entry(1,T,1121),Entry(2,T,1123)],2),T)
        endpoint.health(db,"sysmon","not_installed",T)
        db.commit()
        endpoint.markers(db, {"hosts_file":(1,)}, T)
        endpoint.markers(db, {"hosts_file":(2,)}, T+1)
    for _ in range(2):
        coverage = indicators.collect(cfg)
        assert coverage["channels"]["sysmon"] == "not_installed"
        assert coverage["network"] == "not_started"
    result = indicators.report(cfg.database.path)
    assert len(result["recent"]) == 5
    assert {r["category"] for r in result["recent"]} == {
        "privilege_escalation","persistence","unauthorized_process","ransomware","redirection"}
    assert "S-1-5" not in json.dumps(result)
    assert cli.main(["status"]) == 0
    app = AppTest.from_string("from netsentry import dashboard\nfrom netsentry.settings import load_settings\n"
                              "dashboard.indicator_view(load_settings())",default_timeout=30).run()
    assert not app.exception and app.warning and len(app.dataframe[0].value) == 5


def test_route_selection_change_retention_and_privacy(path, monkeypatch):
    route = [0,0,0,100,7,4,0,0,0,5,0,0,0,0]
    neighbour = [7,6,0x04030202,0x0605,100,3]
    current = link_state.select(7, [route], [neighbour])
    assert current.mac == bytes([2,2,3,4,5,6])
    assert link_state.select(8,[route],[neighbour]) is None
    assert link_state.select(7,[route,route[:3]+[101]+route[4:]],[neighbour]) is None
    assert link_state.select(7,[route],[]).mac is None
    changed = link_state.Link(7,100,b"abcdef")
    new = link_state.Link(7,101,b"abcdef")
    for i, value in enumerate([current, changed, changed, new]):
        indicators._save(path, T+i*10000, 1, value, {}, [])
    indicators._save(path,T+40000,2,current,{},[])
    indicators._save(path,T+150000,2,changed,{},[])
    monkeypatch.setattr(learning,"now_ms",lambda:T+150001)
    results = indicators.report(path)
    assert len(results["recent"]) == 2
    assert {r["category"] for r in results["recent"]} == {"arp_spoofing","redirection"}
    assert b"abcdef" not in indicators.location(path).read_bytes()
    monkeypatch.setattr(learning,"now_ms",lambda:T+8*1440*M)
    assert indicators.report(path)["status"] == "stale" and not indicators.report(path)["recent"]


def test_live_minute_counts_and_incomplete_evidence(tmp_path):
    ledger = tmp_path/"learning.db"
    learning.initialize(ledger)
    with connect(ledger) as db:
        session = learning.begin(db,T,"wifi",1,1.0,"test")
        db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,flows)
            VALUES(?,?,60000,1,1)""",(T,session))
        db.execute("""INSERT INTO network_events(host_id,interface,first_seen_ms,last_seen_ms,
            src_ip,src_port,dst_ip,dst_port,protocol,direction,packet_count,byte_count,tcp_flags,syn_count)
            VALUES('host','wifi',?,?,'192.0.2.1',45000,'192.0.2.2',443,'TCP','inbound',700,42000,2,700)""",(T,T))
    coverage = {}
    assert categories(indicators._network(ledger,T+M,coverage)[0]) == {"dos"}
    with connect(ledger) as db:
        db.execute("UPDATE learning_minutes SET flows=2")
    assert not indicators._network(ledger,T+M,coverage)[0] and coverage["network"]=="partial"
    with connect(ledger) as db:
        db.execute("UPDATE learning_minutes SET issue='loss'")
    assert not indicators._network(ledger,T+M,coverage)[0] and coverage["network"]=="warming_up"


def test_large_sqlite_window_preserves_service_flood_checks(tmp_path):
    """Use actual SQLite aggregation above the Python row cap, with no packets sent."""
    ledger = tmp_path/"volume.db"
    learning.initialize(ledger)
    with connect(ledger) as db:
        session = learning.begin(db,T,"wifi",1,1.0,"test")
        db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,flows)
            VALUES(?,?,60000,1,50001)""",(T,session))
        db.execute("""WITH RECURSIVE sequence(x) AS (
            SELECT 1 UNION ALL SELECT x+1 FROM sequence WHERE x<50001)
            INSERT INTO network_events(host_id,interface,first_seen_ms,last_seen_ms,
            src_ip,src_port,dst_ip,dst_port,protocol,direction,packet_count,byte_count,tcp_flags,syn_count)
            SELECT 'host','wifi',?,?,'192.0.2.'||(x%30+1),x,'192.0.2.200',443,'TCP','inbound',1,60,2,1
            FROM sequence""",(T,T))
    coverage = {}
    results, _ = indicators._network(ledger,T+M,coverage)
    assert coverage["network"] == "flood_only" and len(results) == 1
    assert results[0].category == "ddos" and results[0].count == 50001
    with connect(ledger) as db:
        db.execute("UPDATE network_events SET reply_count=packet_count")
    assert not indicators._network(ledger,T+M,coverage)[0]


def test_bridge_exits_on_updated_supervisor_and_reads_only_requested_workers(dashboard_config, monkeypatch):
    cfg = load_settings()
    control = cli.supervisor.location(cfg)
    cli.supervisor.claim(control)
    calls = []
    cli.supervisor._record(control, {"learning":"running"})
    def capture(cfg, *, bridge):
        calls.append(bridge)
        cli.supervisor._record(control, {"indicators":"running"})
    monkeypatch.setattr(indicators,"collect",capture)
    monkeypatch.setattr(cli,"sleep",lambda n:None)
    cli.bridge(cfg)
    assert calls == [True]


@pytest.mark.anyio
async def test_indicators_require_auth_and_are_scoped_to_primary(path, anyio_backend):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app(path)),
                                 base_url="http://test") as http:
        assert (await http.get("/api/indicators")).status_code == 401
        http.headers["Authorization"] = "Bearer "+access.issue(path,"viewer")
        result = await http.get("/api/indicators")
        assert result.json()["status"]=="not_started" and result.headers["cache-control"]=="no-store"
